"""One-time KeenPanel client list update without database migration on the existing hub."""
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
PREVIOUS = {'panel/static/panel/app.css': 'a6b468de9839d758257679ecb3c182bcdfbd494f6077ea1afd59639c0778aa35',
 'panel/static/panel/app.js': '61da67cf159758a23a5dab84c389bc468e493a1c198081e9d2acc56a822909c4',
 'panel/templates/panel/base.html': 'b1837c62c0a9982cdd1a1a698a0ba9de811a07a9315a6b2cb6c1e0b5ea861c5d',
 'panel/templates/panel/check.html': '76c939a0124e8b085729326a5dead1fbf53aa5cd6b994ed58d80fd640d37c82b',
 'panel/templates/panel/client_actions.html': None,
 'panel/templates/panel/clients.html': '0aab80c4e5a8f115eb2e6ed9776f937def72a109ebc08d23011ec31dd23abc31',
 'panel/templates/panel/icons.html': 'be2f7436a542b6692cf89fe5d6702b5e152682efc56f79def7a0b97e25cc10ae',
 'panel/templates/panel/maintenance.html': '862fea656b73f4e47cfea425269bfdd212585ce54c2a3ba6a4d081df56f986bf',
 'panel/templates/panel/wg_login.html': 'c69d644127a1c06b9f7c3e27d24cafae969a07c335b06c87ff9a51d1291b00d3',
 'panel/urls.py': 'd967091ec1dfac9a2d5a3070f6a5b95835be4f06fde67f424eb364ef5143e9e7',
 'staticfiles/panel/app.css': 'a6b468de9839d758257679ecb3c182bcdfbd494f6077ea1afd59639c0778aa35',
 'staticfiles/panel/app.js': '61da67cf159758a23a5dab84c389bc468e493a1c198081e9d2acc56a822909c4'}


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
        check("KeenPanel</title>" in page and "client-ui-28" in page, "Unexpected login page")
        import json
        manifest = json.loads(fetch("manifest.webmanifest"))
        check(manifest["name"] == manifest["short_name"] == "KeenPanel", "Unexpected PWA name")
        check(fetch("sw.js") == (SOURCE / "panel/service-worker.js").read_text().strip(), "Wrong offline screen")
        print("KeenPanel login, manifest and offline screen verified via HTTPS", flush=True)

    state = snapshot()
    proxy_check()
    healthy(host, b"wireguard-client-ui-25")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    check(backup.stat().st_uid == 0 and backup.stat().st_mode & 0o077 == 0, "Backup directory must be private")
    changes = {name: SOURCE / name.replace("staticfiles/", "panel/static/", 1) for name in PREVIOUS}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/notifications.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0035_client_network_history.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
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
    applied = []

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "wandeny", "proxygrant", "trafficframe", "trafficwatch")]

    def manage(*args, database):
        # Drop privileges before loading application code. Reuse the live service settings.
        variables = {k.decode(): v.decode() for k, v in live.items() if k.startswith((b"KEENETIC_", b"WG_"))}
        variables.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", KEENETIC_DATABASE=str(database))
        subprocess.run(["runuser", "-u", USER, "--", app / ".venv/bin/python", "-B", app / "manage.py", *args],
                       env=variables, cwd=app, check=True)

    def verify():
        check(snapshot() == state, "AmneziaWG configuration changed")

    with tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage:
        staged = Path(stage) / "data.sqlite3"
        with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
            db.backup(copy)
            counts = audit(copy)
            check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                  == ("0035_client_network_history",), "Unexpected schema")
        print("Verified backup", backup, flush=True)
        shutil.copyfile(backup / "data.sqlite3", staged)
        staged.chmod(0o600)
        shutil.chown(staged, USER, USER)
        shutil.chown(stage, USER, USER)
        try:
            # No migration. Only restart the panel unit and its dependent workers.
            for name, src in changes.items():
                target = app / name
                reference = target
                if PREVIOUS[name] is None:
                    check(not target.exists() and not target.is_symlink(), "File appeared during update")
                    reference = app / "panel/templates/panel/router.html"
                else:
                    check(target.read_bytes() == (backup / name).read_bytes(), "File changed during update")
                replace(target, src.read_bytes(), reference)
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if name.startswith("panel/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            manage("check", database=staged)
            manage("migrate", "--check", database=staged)
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "templates=['clients','client_actions','maintenance','base','wg_login','check','icons','app_icon']; "
                   "assert all(get_template('panel/'+t+'.html') for t in templates); "
                   "tpl=get_template('panel/clients.html').template.source; "
                   "assert 'client-filters' in tpl and 'client_actions.html' in tpl and 'client-identity' in tpl; "
                   "assert 'wg_access' in get_template('panel/client_actions.html').template.source; "
                   "print('Validated client list and maintenance templates')",
                   database=staged)
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in staged records")
            verify()
            run("systemctl", "restart", PANEL)
            healthy(host, b"wireguard-client-ui-27")
            check_public_ui()
            if slots == 32:
                for asset in ("traffic.css?v=7", "app.css?v=wireguard-client-ui-27", "app.js?v=firmware-status-20261212-v8-client-ui-28"):
                    result = run("curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                                 "-fs", "--max-time", "8", f"https://{host}/static/panel/{asset}")
                    check(result == (SOURCE / "panel/static/panel" / asset.split("?")[0]).read_text().strip(),
                          "Unexpected published asset")
            proxy_check()
            check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units]), "Service check")
            verify()
            print("Panel and workers verified", flush=True)
        except BaseException:
            if applied:
                for name in reversed(applied):
                    target = app / name
                    if PREVIOUS[name] is None:
                        target.unlink()
                    else:
                        replace(target, (backup / name).read_bytes(), backup / name)
                run("systemctl", "restart", PANEL)
            healthy(host, b"wireguard-client-ui-25")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("awg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("AmneziaWG peers:", len(times), "fresh handshakes:", fresh, flush=True)


    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units]), "Service check")
    healthy(host, b"wireguard-client-ui-27")
    proxy_check()
    verify()
    check(all((app / name).read_bytes() == src.read_bytes() for name, src in changes.items()), "Release mismatch")
    print("KeenPanel ffc5209 files, traffic, onboarding, panel, proxy, AmneziaWG services and peers verified", flush=True)
if __name__ == "__main__":
    os.umask(0o077)
    main()
