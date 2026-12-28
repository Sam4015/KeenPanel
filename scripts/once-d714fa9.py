"""One-time PWA update without database migration on the existing hub."""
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
PREVIOUS = {'panel/pwa.py': None,
 'panel/service-worker.js': None,
 'panel/static/panel/app.css': '26b57edbe33d9c989cc2e815121d56edfce4fb903c6d9e5ac92dd6e2b71dd4a7',
 'panel/static/panel/pwa.js': None,
 'panel/static/panel/pwa/v1/apple-touch-icon-180.png': None,
 'panel/static/panel/pwa/v1/favicon-32.png': None,
 'panel/static/panel/pwa/v1/favicon.svg': None,
 'panel/static/panel/pwa/v1/icon-192.png': None,
 'panel/static/panel/pwa/v1/icon-512.png': None,
 'panel/static/panel/pwa/v1/maskable-512.png': None,
 'panel/templates/panel/base.html': 'f066db6b4807a24e57656a1a38555b0d5f8cc187af1f6385baa3be6c24f5d2ec',
 'panel/templates/panel/icons.html': '813359d11d2a3742ff0a90ab40827c9a926d5d4b9b72df9aa5dc967f3dca801a',
 'panel/templates/panel/login.html': '2dce0e194792ab7f480185f5bf38c10495c9960568870cd8967558da458b976b',
 'panel/templates/panel/settings.html': 'f0b135e2fa845fb1f40ad66581b16882a4277f8140eb618c3a81b2343cfff3b6',
 'panel/urls.py': '95ac1218a0461f85c80b2d8cdcd940ad327d91eb9fafe0a5e15e524edc387b94',
 'staticfiles/panel/app.css': '26b57edbe33d9c989cc2e815121d56edfce4fb903c6d9e5ac92dd6e2b71dd4a7',
 'staticfiles/panel/pwa.js': None,
 'staticfiles/panel/pwa/v1/apple-touch-icon-180.png': None,
 'staticfiles/panel/pwa/v1/favicon-32.png': None,
 'staticfiles/panel/pwa/v1/favicon.svg': None,
 'staticfiles/panel/pwa/v1/icon-192.png': None,
 'staticfiles/panel/pwa/v1/icon-512.png': None,
 'staticfiles/panel/pwa/v1/maskable-512.png': None}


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

    state = snapshot()
    proxy_check()
    healthy(host, b"wireguard-client-ui-17")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    changes = {name: SOURCE / name.replace("staticfiles/", "panel/static/", 1) for name in PREVIOUS}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/notifications.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0032_ssh_result.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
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
    print("Verified aa6588b baseline for PWA release and", slots, "AmneziaWG slots", flush=True)
    timers = [t for t in ["keenetic-check-status.timer", "keenetic-check-panels.timer", *units[2:]] if active(t)]
    applied = []
    created = []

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
                check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0032_ssh_result",), "Need migration 0032")
            print("Verified backup", backup, flush=True)
            for root in ("panel/static/panel", "staticfiles/panel"):
                for sub in ("pwa", "pwa/v1"):
                    directory = app / root / sub
                    check(directory.resolve() == directory and not directory.exists(), "Unexpected PWA directory")
                    directory.mkdir()
                    created.append(directory)
                    directory.chmod(0o755)
            for name, src in changes.items():
                target = app / name
                reference = target
                if PREVIOUS[name] is None:
                    if name.startswith("staticfiles/"):
                        reference = app / "staticfiles/panel/app.css"
                    elif name.startswith("panel/static/"):
                        reference = app / "panel/static/panel/app.css"
                    else:
                        reference = app / "panel/urls.py"
                replace(target, src.read_bytes(), reference)
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if name.startswith("panel/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            shutil.copyfile(backup / "data.sqlite3", staged)
            staged.chmod(0o600)
            shutil.chown(staged, USER, USER)
            shutil.chown(stage, USER, USER)
            manage("check", database=staged)
            manage("migrate", "--check", database=staged)
            manage("shell", "-c",
                   "from django.template.loader import get_template; from panel import wg_ssh, wg_transport, wg_setup, wg_views; assert callable(wg_views.toggle_login); assert callable(wg_setup.resume_sni); "
                   "assert callable(wg_ssh.read_console) and callable(wg_transport.linked_tls_name); "
                   "[get_template('panel/' + n + '.html') for n in ('settings','login','ip_copy','tunnel_state','client_menu','create_dialog','wg_entry','icons','proxy_entry','wireguard','wg_ssh_result','app_form','app_launcher','router','wg_certificate_name','wg_guide','base','access','wg_progress','clients')]",
                   database=staged)
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0032_ssh_result",), "Missing migration 0032")
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as live_db:
                check(audit(live_db) == counts, "Unexpected changes in live data")
            verify()
            print("Validated schema 0032, keeping original database", flush=True)
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"wireguard-client-ui-18")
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
            for path, marker in [("manifest.webmanifest", b"KeenPanel"), ("sw.js", b"self.clients.claim")]:
                page = subprocess.check_output(["curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                                                "-fsS", "--max-time", "5", f"https://{host}/{path}"])
                check(marker in page, "PWA check failed: " + path)
            if app != Path("/srv/keen-hub-ci"):
                for name in changes:
                    if name.startswith("staticfiles/"):
                        path = name.replace("staticfiles/", "static/", 1)
                        data = subprocess.check_output(["curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                                                        "-fsS", "--max-time", "5", f"https://{host}/{path}"])
                        check(data == changes[name].read_bytes(), "PWA static check failed: " + path)
            print("Panel and workers verified", flush=True)
            run("systemctl", "start", *timers)
            check(all(active(unit) for unit in units + timers), "Unit check failed")
        except BaseException:
            if applied or created:
                quiesce()
                for name in reversed(applied):
                    target = app / name
                    if PREVIOUS[name] is None:
                        target.unlink()
                    else:
                        replace(target, (backup / name).read_bytes(), backup / name)
                for directory in reversed(created):
                    directory.rmdir()
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
            healthy(host, b"wireguard-client-ui-17")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("awg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("AmneziaWG peers:", len(times), "fresh handshakes:", fresh, flush=True)


    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units, *timers]), "Service check")
    healthy(host, b"wireguard-client-ui-18")
    proxy_check()
    verify()
    check(all((app / name).read_bytes() == src.read_bytes() for name, src in changes.items()), "Release mismatch")
    print("PWA d714fa9 files, traffic, onboarding, panel, proxy, AmneziaWG services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
