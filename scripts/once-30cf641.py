"""Upgrade the existing KeenPanel hub to 30cf641 with migration 0036 and rollback."""
import hashlib
import os
import pwd
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

PANEL = "keenetic-panel.service"
USER = "keenetic-webpanel"
DB = Path("/var/lib/keenetic-webpanel/data.sqlite3")
SOURCE = Path(__file__).resolve().parents[1]
PROXY = "keen-wg-proxy.service"
TRAFFIC = "keenetic-traffic.service"
ONBOARD = "keen-wg-onboard.service"
PREVIOUS = {'panel/migrations/0036_proxy_origins.py': None,
 'panel/models.py': 'f46c7a546c03d130b77eec7d805882dd9fc6f28c45a6c91672f018beb4b97fb4',
 'panel/static/panel/app.css': '20abc75a76b550dec5bfa264fae54b07c690cd129d0d3b0cf2d3b29f702e6d5c',
 'panel/static/panel/app.js': '6b5a95fda09075e73288a81a67fa7001c91b5f3d5f5fe07a73648d7fad680d7c',
 'panel/templates/panel/base.html': '417f8c5052af424bfeb9112910f22c170996e4e1e0c2202756bf84a0007fcb6c',
 'panel/templates/panel/notifications.html': 'ee47ca25269d65f69c63973b3bae390a6886a02ce1a2dd3e6e740719cee7b5dd',
 'panel/wg_origins.py': None,
 'panel/wg_proxy.py': 'f8d0450934d2a6535f02e201211150f4e073590511586d091ca5a38c2c8869a2',
 'panel/wg_views.py': '3a7abae027ac9fdaba9e6d21d9759851f5e9439dd312a9e2333f22da48f91a98',
 'settings.py': 'b0b97b23ee261cd421b22404a389df99f6978e585969f1c1414e266ff8596927',
 'staticfiles/panel/app.css': '20abc75a76b550dec5bfa264fae54b07c690cd129d0d3b0cf2d3b29f702e6d5c',
 'staticfiles/panel/app.js': '6b5a95fda09075e73288a81a67fa7001c91b5f3d5f5fe07a73648d7fad680d7c'}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def active(unit):
    return subprocess.call(["systemctl", "is-active", "--quiet", unit]) == 0


def replace(target, content, reference):
    # Copy existing mode and ACL, including the service account's read access.
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        tmp.write(content)
    try:
        os.chown(tmp.name, reference.stat().st_uid, reference.stat().st_gid)
        shutil.copymode(reference, tmp.name)
        for key in os.listxattr(reference):
            if key == "system.posix_acl_access":
                os.setxattr(tmp.name, key, os.getxattr(reference, key))
        os.replace(tmp.name, target)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def healthy(host, marker):
    for _ in range(15):
        result = subprocess.run(["curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                                 "-fs", "--max-time", "3", f"https://{host}/login/"], stdout=subprocess.PIPE)
        if result.returncode == 0 and marker in result.stdout and active(PANEL):
            return
        time.sleep(1)
    raise RuntimeError("HTTPS login check failed")


def main():
    app, env, backup = map(Path, sys.argv[1:])
    check(os.geteuid() == 0 and active(PANEL), "Panel must be active")
    check(run("systemctl", "show", PANEL, "-p", "User", "--value") == USER, "Unexpected user")
    check(app == Path(run("systemctl", "show", PANEL, "-p", "WorkingDirectory", "--value")), "Unexpected app")
    pid = run("systemctl", "show", PANEL, "-p", "MainPID", "--value")
    proc = Path("/proc") / pid
    live = dict(s.split(b"=", 1) for s in (proc / "environ").read_bytes().split(b"\0") if b"=" in s)
    check(live.get(b"KEENETIC_DATABASE") == bytes(DB) and DB.is_file() and not DB.is_symlink(), "Unexpected DB")
    uid = pwd.getpwnam(USER).pw_uid
    check(DB.stat().st_uid == uid == proc.stat().st_uid and app.stat().st_uid == 0, "Unexpected owner")
    host = live[b"WG_ENDPOINT"].decode()
    check(host and host in Path("/etc/keen-wg/panel.env").read_text().split("WG_ENDPOINT=")[-1].splitlines(),
          "Unexpected WG endpoint")
    units = ["keen-wg.service", "keen-wg-sync.socket", "keen-wg-refresh.timer", "keen-wg-check.timer"]
    check(all(active(unit) for unit in units), "Hub not active")
    check(live.get(b"WG_PANEL_HOST") == live.get(b"WG_PROXY_DOMAIN") == host.encode(), "Unexpected domain")
    slots = int(live[b"WG_LAN_SLOTS"])
    check(1 <= slots <= 128, "Unexpected slots")

    devices = ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]

    def snapshot():
        state = {}
        for field in ("listen-port", "public-key", "allowed-ips"):
            for line in run("awg", "show", "all", field).splitlines():
                dev, *parts = line.split()
                if dev in devices:
                    state.setdefault((dev, field), []).append(tuple(parts))
        check(all((dev, field) in state for field in ("public-key", "listen-port")
                  for dev in devices), "Unexpected hub layout")
        return {key: sorted(rows) for key, rows in state.items()}

    def proxy_check():
        alias = "0"*32 + "." + host
        for _ in range(15):
            probe = subprocess.run(["curl", "-q", "--noproxy", "*", "--resolve", f"{alias}:443:127.0.0.1",
                                    "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}",
                                    f"https://{alias}/"], capture_output=True)
            if active(PROXY) and not probe.returncode and probe.stdout == b"403":
                return
            time.sleep(.5)
        raise RuntimeError("Proxy access check failed")

    def check_public_ui():
        def fetch(path):
            return run("curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                       "-fs", "--max-time", "6", f"https://{host}/{path}")
        page = fetch("login/")
        check("KeenPanel</title>" in page and "client-ui-31" in page, "Unexpected login page")
        import json
        manifest = json.loads(fetch("manifest.webmanifest"))
        check(manifest["name"] == manifest["short_name"] == "KeenPanel", "Unexpected PWA name")
        check(fetch("sw.js") == (SOURCE / "panel/service-worker.js").read_text().strip(), "Wrong offline screen")
        print("KeenPanel login, manifest and offline screen verified via HTTPS", flush=True)

    check(live.get(b"WG_HTTP_ORIGINS") != b"1", "Expected existing wildcard TLS")
    state = snapshot()
    proxy_check()
    healthy(host, b"wireguard-client-ui-31")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    check(backup.stat().st_uid == 0 and backup.stat().st_mode & 0o077 == 0, "Backup directory must be private")
    changes = {name: SOURCE / name.replace("staticfiles/", "panel/static/", 1) for name in PREVIOUS}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/notifications.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0035_client_network_history.py", "panel/templates/panel/removal_notice.html"]:

        check((app / name).read_bytes() == (SOURCE / name).read_bytes(), "Unexpected " + name)
    for name in PREVIOUS:
        target = app / name
        check(target.resolve() == target and not target.is_symlink(), "Unexpected path " + name)
        expected = PREVIOUS[name]
        if expected is None:
            check(not target.exists(), "Unexpected existing " + name)
            continue
        check(target.stat().st_uid == 0, "Unexpected ownership " + name)
        check(hashlib.sha256(target.read_bytes()).hexdigest() == expected, "Unexpected version " + name)
        dest = backup / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, dest)
        os.chown(dest, target.stat().st_uid, target.stat().st_gid)
        shutil.copystat(target, dest)
        check(dest.read_bytes() == target.read_bytes(), "Backup mismatch")
    print("Verified previous baseline for panel files and published assets and", slots, "AmneziaWG slots", flush=True)
    timers = [t for t in ["keenetic-check-status.timer", "keenetic-check-panels.timer", *units[2:]] if active(t)]
    applied = []

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "wandeny", "proxygrant", "trafficframe", "trafficwatch", "trafficperiod", "panelevent", "networksnapshot", "tunnelobservation")]

    def manage(*args, database):
        # Drop privileges before loading application code. Reuse the live service settings.
        variables = {k.decode(): v.decode() for k, v in live.items() if k.startswith((b"KEENETIC_", b"WG_"))}
        variables.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", KEENETIC_DATABASE=str(database))
        subprocess.run(["runuser", "-u", USER, "--", app / ".venv/bin/python", "-B", app / "manage.py", *args],
                       env=variables, cwd=app, check=True)

    def verify():
        check(snapshot() == state, "AmneziaWG configuration changed")

    def quiesce():
        run("systemctl", "stop", *timers)
        # Allow any scheduled firewall transaction to finish before pausing the panel.
        jobs = [t.removesuffix(".timer") + ".service" for t in timers]
        for _ in range(60):
            if all(run("systemctl", "show", task, "-p", "ActiveState", "--value") in
                   ("inactive", "failed") for task in jobs):
                break
            time.sleep(1)
        else:
            raise RuntimeError("Scheduled checks still active")
        run("systemctl", "stop", ONBOARD, PANEL, PROXY, TRAFFIC)

    def schema(database):
        with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as db:
            check(audit(db) == counts, "Unexpected data changes")
            check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                  == ("0036_proxy_origins",), "Missing migration 0036")
            for table in ("panel_proxyorigin",):
                check(db.execute("SELECT COUNT(*) FROM " + table).fetchone() == (0,), "Unexpected entries in " + table)
            check(db.execute("SELECT id, login_mode, encrypted_credentials FROM panel_localapp ORDER BY id").fetchall()
                  == approvals, "Existing application sign-in settings changed")

    migrated = False
    with tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage:
        staged = Path(stage) / "data.sqlite3"
        try:
            quiesce()
            verify()
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
                    closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
                check(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "Unexpected journal")
                db.backup(copy)
                counts = audit(copy)
                approvals = copy.execute("SELECT id, login_mode, encrypted_credentials FROM panel_localapp ORDER BY id").fetchall()
                check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0035_client_network_history",), "Need migration 0035")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                template = target if PREVIOUS[name] else app / (
                    "panel/migrations/0035_client_network_history.py" if "migrations/" in name else
                    "panel/wg_proxy.py")
                if PREVIOUS[name] is None:
                    check(not target.exists() and not target.is_symlink(), "File appeared during update")
                else:
                    check(target.read_bytes() == (backup / name).read_bytes(), "File changed during update")
                replace(target, src.read_bytes(), template)
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if name.startswith("panel/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            shutil.copyfile(backup / "data.sqlite3", staged)
            staged.chmod(0o600)
            shutil.chown(staged, USER, USER)
            shutil.chown(stage, USER, USER)
            manage("check", database=staged)
            manage("migrate", "panel", "0036", "--noinput", database=staged)
            manage("migrate", "--check", database=staged)
            manage("shell", "-c",
                   "from django.template.loader import get_template; from panel import wg_proxy, wg_origins; "
                   "tpl=get_template('panel/notifications.html').template.source; "
                   "assert tpl.count('data-clear-all') == 1 and 'data-confirm-clear' not in tpl; "
                   "assert 'client-ui-32' in get_template('panel/base.html').template.source",
                   database=staged)
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            schema(staged)
            verify()
            migrated = True
            manage("migrate", "panel", "0036", "--noinput", database=DB)
            schema(DB)
            verify()
            print("Validated schema 0036, traffic samples and app permissions preserved", flush=True)
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"wireguard-client-ui-32")
            check_public_ui()
            for name in ("app.css", "app.js", "traffic.css", "traffic.js"):
                check((app / "staticfiles/panel" / name).read_bytes() == (SOURCE / "panel/static/panel" / name).read_bytes(),
                      "Published static asset mismatch")
            proxy_check()
            verify()
            run("systemctl", "start", TRAFFIC, ONBOARD)
            time.sleep(3)
            for service in (TRAFFIC, ONBOARD):
                check(active(service) and run("systemctl", "show", service, "-p", "User", "--value") == USER
                      and run("systemctl", "show", service, "-p", "NRestarts", "--value") == "0",
                      "Service startup failed: " + service)
            check(run("systemctl", "is-enabled", ONBOARD) == "enabled", "Onboard not enabled")
            verify()
            print("Panel and workers verified", flush=True)
            run("systemctl", "start", *timers)
            check(all(active(unit) for unit in units + timers), "Unit check failed")
        except BaseException:
            if applied:
                quiesce()
                # Reverse only this migration, preserving writes since the service restart.
                if migrated:
                    manage("migrate", "panel", "0035", "--noinput", database=DB)
                for name in reversed(applied):
                    target = app / name
                    if PREVIOUS[name] is None:
                        target.unlink()
                    else:
                        replace(target, (backup / name).read_bytes(), backup / name)
                manage("migrate", "--check", database=DB)
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
            healthy(host, b"wireguard-client-ui-31")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("awg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("AmneziaWG peers:", len(times), "fresh handshakes:", fresh, flush=True)


    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units]), "Service check")
    healthy(host, b"wireguard-client-ui-32")
    proxy_check()
    verify()
    check(all((app / name).read_bytes() == src.read_bytes() for name, src in changes.items()), "Release mismatch")
    print("KeenPanel 30cf641 files, traffic, onboarding, panel, proxy, AmneziaWG services and peers verified", flush=True)
if __name__ == "__main__":
    os.umask(0o077)
    main()
