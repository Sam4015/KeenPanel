"""One-time first RCI enrollment update without database migration on the existing hub."""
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
PREVIOUS = {'panel/management/commands/wg_onboard.py': '6087da59af4bfb047f999416afcda6237985445f39c40afd05f308f76699d0f6',
 'panel/wg_rejoin.py': '2d261a329f5b96c6e12d817eabe5b0d4378ac34a2595dd06d5161465cec2d5e6'}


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

    def snapshot():
        return tuple(run("wg", "show", dev, key) for dev in
                     ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
                     for key in ("listen-port", "public-key", "allowed-ips"))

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
    healthy(host, b"firmware-status-20261212-v8-client-ui-20")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    changes = {name: SOURCE / name for name in PREVIOUS}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/notifications.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0029_panel_events.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
        check((app / name).read_bytes() == (SOURCE / name).read_bytes(), "Unexpected " + name)
    for name, src in changes.items():
        target = app / name
        check(target.resolve() == target and not target.is_symlink(), "Unexpected path " + name)
        expected = PREVIOUS[str(src.relative_to(SOURCE))]
        if expected is None:
            check(not target.exists(), "Unexpected existing file " + name)
            continue
        check(target.stat().st_uid == 0, "Unexpected ownership " + name)
        check(hashlib.sha256(target.read_bytes()).hexdigest() == expected, "Unexpected version " + name)
        dest = backup / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, dest)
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
        check(snapshot() == state, "WireGuard configuration changed")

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
                      == ("0029_panel_events",), "Need migration 0029")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                reference = app / ("staticfiles/panel/app.js" if name.startswith("staticfiles/")
                                   else "panel/migrations/0029_panel_events.py")
                replace(target, src.read_bytes(), target if target.exists() else reference)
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
                   "from django.template.loader import get_template; "
                   "from panel.management.commands.wg_onboard import resume_rejoins; "
                   "from panel.wg_rejoin import automatic_hint; "
                   "[get_template('panel/' + n + '.html') for n in ('router','wg_certificate_name','wg_guide','base','access','wg_progress','clients')]",
                   database=staged)
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0029_panel_events",), "Missing migration 0029")
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as live_db:
                check(audit(live_db) == counts, "Unexpected changes in live data")
            verify()
            print("Validated schema 0029, keeping original database", flush=True)
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"firmware-status-20261212-v8-client-ui-20")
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
                for name in reversed(applied):
                    target = app / name
                    if (backup / name).exists():
                        replace(target, (backup / name).read_bytes(), backup / name)
                    else:
                        target.unlink(missing_ok=True)
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
            healthy(host, b"firmware-status-20261212-v8-client-ui-20")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("wg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


    # No names, IPs, certificate identifiers or credentials in deployment output.
    def summary():
        with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
            return db.execute("""
                SELECT count(*), coalesce(sum(c.status='online'),0),
                       coalesce(sum(c.status='online' AND c.endpoint LIKE 'https://%'),0),
                       coalesce(sum(c.wg_setup_started IS NOT NULL),0),
                       coalesce(sum(c.wg_tls_pin='pending'),0),
                       coalesce(sum(c.diagnostic_message LIKE '%SNI%'),0),
                       coalesce(sum(c.diagnostic_message LIKE '%прежний сертификат%'),0),
                       coalesce(sum(c.diagnostic_message LIKE '%парол%'),0),
                       (SELECT count(*) FROM panel_routercertificate WHERE unixepoch(expires_at)>unixepoch())
                FROM panel_connection c JOIN panel_wireguardpeer p ON p.id=c.wg_peer_id
                WHERE p.deleting=0
            """).fetchone()

    print("Before enrollment: active, online, HTTPS, queued, pending, SNI, key mismatch, login issue, saved:", summary(), flush=True)
    manage("shell", "-c", """
from datetime import timedelta
from django.utils import timezone
from panel.models import Connection, RouterCertificate
from panel.wg_rejoin import recall, lookup, unique_label
from panel.wg_transport import SNI_MESSAGES, auto_endpoint
for c in Connection.objects.filter(wg_peer__deleting=False,wg_tls_pin='pending'):
    peer = c.wg_peer
    records = RouterCertificate.objects.filter(owner_id=c.router.owner_id, expires_at__gt=timezone.now())
    print('Pending criteria offline SNI recent credentials tunnel target idle hint unique matching-label:',
        c.status == 'offline', c.diagnostic_message in SNI_MESSAGES,
        bool(c.checked_at and c.checked_at>=timezone.now()-timedelta(days=1)),
        c.auth_method=='digest' and c.password.startswith('fernet$'), peer.tunnel[0]=='online',
        c.endpoint==auto_endpoint(peer), not c.wg_setup_started and not c.wg_retry_at,
        bool(recall(c)), unique_label(c.router), records.filter(lookup=lookup(c.router)).exists())
""", database=DB)
    manage("wg_onboard", "--resume-rejoins", database=DB)
    for _ in range(65):
        time.sleep(1)
        if not summary()[3]:
            break
    print("After enrollment: active, online, HTTPS, queued, pending, SNI, key mismatch, login issue, saved:", summary(), flush=True)
    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units, *timers]), "Service check")
    healthy(host, b"firmware-status-20261212-v8-client-ui-20")
    proxy_check()
    verify()
    print("Traffic, onboarding, panel, proxy, WireGuard services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
