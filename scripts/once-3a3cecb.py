"""One-time RCI certificate discovery update with a staged SSH dependency and migration 0031 on the existing hub."""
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
PREVIOUS = {'panel/management/commands/check_status.py': 'f598bccc866b6a09db4b741fe390171849c638ad50b7af5e3de686a995cb2b41',
 'panel/management/commands/wg_onboard.py': 'dd7bd9128cfce545cea80d8a772c57729e154a585c33b97ec28b9b6aae1e9c6e',
 'panel/migrations/0031_ssh_certificate_discovery.py': None,
 'panel/models.py': '8766bac66c5f4a096d5694df242bb446f22f3c83b3ee5a6ba4bbe33373166fc6',
 'panel/templates/panel/wg_certificate_name.html': '460ce4634fb474bfaa8587395965ef6f1b3a4dba388b1b36c41b0485cc212550',
 'panel/templates/panel/wg_entry.html': 'f6470d9994fccc96d2b87a03f01ff2a5cbb54a658198dbde922dc5483a0e12ad',
 'panel/templates/panel/wg_guide.html': '0ab8474dc5117ebf1f7fdda64eb76aeaa7358c7b04c60daf3af80d7399b28821',
 'panel/wg_onboarding.py': '8f65fe71209d6e658898d64f3a9c1f9a58025e6c6018d3058339da8d845d0dbe',
 'panel/wg_setup.py': '5776ea97c3aa305fd3c12e5437ca44732b4ddd8aa6e68faafc7d41afc47f9b25',
 'panel/wg_ssh.py': None,
 'panel/wg_transport.py': 'd97f49b192c989467f3e1b28760c4f5895fa4a2182bb856f7d585e8442e48515',
 'panel/wg_views.py': '37a6693a259909e725354e290814180c270a713a2fcd5a409618c0f41bbdf922',
 'panel/wireguard.py': 'cecb6a49558d985f3e2db7fea0172ad3c62ee65e7b1e3f5bbbb0aea30a56f98f',
 'requirements.txt': '810ba5e5d656328a4f0d95b5b932010da8395c7ee24e481a865eafe6c88b9995'}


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
    healthy(host, b"client-ui-21")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    changes = {name: SOURCE / name for name in PREVIOUS}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/notifications.py", "manage.py", "wsgi.py", "panel/migrations/0030_awg_profile_labels.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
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
    print("Verified 9572cac baseline for the SSH update and", slots, "AmneziaWG slots", flush=True)
    timers = [t for t in ["keenetic-check-status.timer", "keenetic-check-panels.timer", *units[2:]] if active(t)]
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
                  == ("0031_ssh_certificate_discovery",), "Missing migration 0031")
            check(db.execute("SELECT count(*) FROM panel_connection WHERE wg_ssh_once IS NOT ''").fetchone()
                  == (0,), "Existing profile opted in")

    venv = app / ".venv"
    check(venv.is_dir() and not venv.is_symlink() and venv.stat().st_uid == 0, "Unexpected Python environment")
    check(shutil.disk_usage(app).free > 512 * 1024**2, "Insufficient staging space")
    switched = migrated = False
    with tempfile.TemporaryDirectory(prefix=".release-", dir=app) as folder, \
            tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage:
        # Keep the original interpreter and all packages intact until the health checks pass.
        prepared, previous = Path(folder) / "new", Path(folder) / "old"
        if app.stat().st_dev == backup.stat().st_dev:
            previous = backup / ".venv"
        else:
            run("cp", "-a", venv, backup / ".venv")
        run("cp", "-a", venv, prepared)
        python = prepared / "bin/python"
        options = ["--no-index", "--find-links=/root/keen-lab-wheels"] if app.name == "keen-hub-ci" else []
        check(Path(run(python, "-I", "-c", "import sys; print(sys.prefix)")) == prepared, "Bad venv prefix")
        subprocess.run([python, "-I", "-m", "pip", "--isolated", "install", "-q", "--disable-pip-version-check",
                        "--no-cache-dir", "--only-binary=:all:", *options, "-r", SOURCE / "requirements.txt"], check=True)
        run(python, "-I", "-m", "pip", "--isolated", "check")
        run(python, "-I", "-c", "import paramiko, django, cryptography, aiohttp, gunicorn")
        run("setfacl", "-R", "-P", "-m", f"u:{USER}:rX", prepared)
        print("Prepared independent Python environment with Paramiko", flush=True)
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
                      == ("0030_awg_profile_labels",), "Need migration 0030")
            print("Verified backup", backup, flush=True)
            venv.rename(previous)
            try:
                prepared.rename(venv)
            except BaseException:
                previous.rename(venv)
                raise
            switched = True
            for name, src in changes.items():
                target = app / name
                template = target if PREVIOUS[name] else app / (
                    "panel/migrations/0030_awg_profile_labels.py" if "migrations/" in name else "panel/wg_setup.py")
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
            manage("migrate", "panel", "0031", "--noinput", database=staged)
            manage("migrate", "--check", database=staged)
            manage("shell", "-c",
                   "from django.template.loader import get_template; from panel import wg_ssh; import paramiko; "
                   "[get_template('panel/' + n + '.html') for n in ('wg_entry','app_form','app_launcher','router','wg_certificate_name','wg_guide','base','access','wg_progress','clients')]",
                   database=staged)
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            schema(staged)
            verify()
            manage("migrate", "panel", "0031", "--noinput", database=DB)
            migrated = True
            schema(DB)
            verify()
            print("Validated schema 0031, existing profiles have no SSH consent", flush=True)
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"client-ui-21")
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
            if switched:
                quiesce()
                # Reverse only this migration, preserving writes since the service restart.
                if migrated:
                    manage("migrate", "panel", "0030", "--noinput", database=DB)
                for name in reversed(applied):
                    target = app / name
                    if PREVIOUS[name] is None:
                        target.unlink()
                    else:
                        replace(target, (backup / name).read_bytes(), backup / name)
                venv.rename(prepared)
                previous.rename(venv)
                manage("migrate", "--check", database=DB)
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
            healthy(host, b"client-ui-21")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("awg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("AmneziaWG peers:", len(times), "fresh handshakes:", fresh, flush=True)


    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units, *timers]), "Service check")
    healthy(host, b"client-ui-21")
    proxy_check()
    verify()
    check(all((app / name).read_bytes() == src.read_bytes() for name, src in changes.items()), "Release mismatch")
    print("RCI 3a3cecb files, traffic, onboarding, panel, proxy, AmneziaWG services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
