"""One-time client network history update and migration 0035 on the existing hub."""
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
PREVIOUS = {'panel/management/commands/check_status.py': '73328391d1dc620ceaec72d2fc0e75706fd4db80a8c8fb1b1785b0fdcc4f6c44',
 'panel/management/commands/collect_traffic.py': '5609be9294683a43e0482f4b84f692cb9af90acf54aa0db60d5d08d9b48853cf',
 'panel/management/commands/wg_sync.py': 'ae9e76fe82032f3b8e402ef378473d63944c43d44599ca187dfea78f76f18229',
 'panel/migrations/0035_client_network_history.py': None,
 'panel/models.py': '5b50c2539c65ab0a0172dab0bdf609a525f794a30959364c1eed81dec058444a',
 'panel/network_summary.py': None,
 'panel/static/panel/traffic.css': 'f9f6e36db30654d484a7a292c990ad683a30d415e7a0ba840ef3122b7e7ce653',
 'panel/static/panel/traffic.js': 'c22c7861c1a55304ec43e8321876eb8571e76215319c202928804c4692d6f440',
 'panel/templates/panel/load_history.html': None,
 'panel/templates/panel/local_network.html': None,
 'panel/templates/panel/router.html': '56dbf7a5948ac8e3ebfa6711442909f0bcec32bb4ef527c783db9cc00c53fb75',
 'panel/traffic.py': 'e7498f9d85d72262c27e7177e30f38002c1f5141a59086718dc3b453d5e8a2ac',
 'panel/tunnel_history.py': None,
 'panel/urls.py': '61de860833b4c500af5d5fb63b930783d3024d09acddf5fbdd3298efb9efd148',
 'staticfiles/panel/traffic.css': 'f9f6e36db30654d484a7a292c990ad683a30d415e7a0ba840ef3122b7e7ce653',
 'staticfiles/panel/traffic.js': 'c22c7861c1a55304ec43e8321876eb8571e76215319c202928804c4692d6f440'}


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
        check("KeenPanel</title>" in page and "client-ui-24" in page, "Unexpected login page")
        import json
        manifest = json.loads(fetch("manifest.webmanifest"))
        check(manifest["name"] == manifest["short_name"] == "KeenPanel", "Unexpected PWA name")
        check(fetch("sw.js") == (SOURCE / "panel/service-worker.js").read_text().strip(), "Wrong offline screen")
        print("KeenPanel login, manifest and offline screen verified via HTTPS", flush=True)

    state = snapshot()
    proxy_check()
    healthy(host, b"wireguard-client-ui-23")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    check(backup.stat().st_uid == 0 and backup.stat().st_mode & 0o077 == 0, "Backup directory must be private")
    changes = {name: SOURCE / name.replace("staticfiles/", "panel/static/", 1) for name in PREVIOUS}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/notifications.py", "panel/pwa.py", "panel/templates/panel/wg_login.html", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0034_interface_traffic_periods.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
        check((app / name).read_bytes() == (SOURCE / name).read_bytes(), "Unexpected " + name)
    for name, src in changes.items():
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
    print("Verified 42f8d56 baseline for the network history update and", slots, "AmneziaWG slots", flush=True)
    timers = [t for t in ["keenetic-check-status.timer", "keenetic-check-panels.timer", *units[2:]] if active(t)]
    applied = []

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "wandeny", "proxygrant", "trafficframe", "trafficwatch", "trafficperiod")]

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
                  == ("0035_client_network_history",), "Missing migration 0035")
            for table in ("panel_networksnapshot", "panel_tunnelobservation"):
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
                      == ("0034_interface_traffic_periods",), "Need migration 0034")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                template = target if PREVIOUS[name] else app / (
                    "panel/migrations/0034_interface_traffic_periods.py" if "migrations/" in name else
                    "panel/templates/panel/traffic.html" if name.endswith(".html") else "panel/traffic.py")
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
            manage("migrate", "panel", "0035", "--noinput", database=staged)
            manage("migrate", "--check", database=staged)
            manage("shell", "-c",
                   "from django.template.loader import get_template; from panel import traffic, traffic_periods; "
                   "[get_template('panel/' + n + '.html') for n in ('local_network','load_history','interface_groups','interfaces','traffic','overview','base','clients','router','login')]",
                   database=staged)
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            schema(staged)
            manage("shell", "-c",
                   "from panel.models import Connection, WireGuardPeer; "
                   "from panel import network_summary, tunnel_history; "
                   "cards=[network_summary.dashboard(c) for c in Connection.objects.all() if c.interfaces_data]; "
                   "print('Migrated copy, cards and load metrics:', len(cards),sum('load' in x for x in cards)); "
                   "assert all(tunnel_history.summary(p) is None for p in WireGuardPeer.objects.all())",
                   database=staged)
            verify()
            manage("migrate", "panel", "0035", "--noinput", database=DB)
            migrated = True
            schema(DB)
            verify()
            print("Validated schema 0035, traffic samples and app permissions preserved", flush=True)
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"wireguard-client-ui-23")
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
                    manage("migrate", "panel", "0034", "--noinput", database=DB)
                for name in reversed(applied):
                    target = app / name
                    if PREVIOUS[name] is None:
                        target.unlink()
                    else:
                        replace(target, (backup / name).read_bytes(), backup / name)
                manage("migrate", "--check", database=DB)
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
            healthy(host, b"wireguard-client-ui-23")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    # Confirm the existing hub timer is recording observations, without initiating router checks.
    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
        for pause in range(32):
            observed = db.execute("SELECT COUNT(DISTINCT peer_id) FROM panel_tunnelobservation").fetchone()[0]
            if observed:
                break
            time.sleep(2)
        print("Peers observed by scheduled timer:", observed, flush=True)
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("awg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("AmneziaWG peers:", len(times), "fresh handshakes:", fresh, flush=True)


    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units, *timers]), "Service check")
    healthy(host, b"wireguard-client-ui-23")
    proxy_check()
    verify()
    check(all((app / name).read_bytes() == src.read_bytes() for name, src in changes.items()), "Release mismatch")
    print("KeenPanel 0b1b128 files, traffic, onboarding, panel, proxy, AmneziaWG services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
