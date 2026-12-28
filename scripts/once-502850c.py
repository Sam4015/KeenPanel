"""One-time offline revocation and UI update without database migration on the existing hub."""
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
PREVIOUS = {'panel/notifications.py': '97edec7c7beb6d19a300d96d7f1b44389b11c83025eaf9c8575ce8abe6459211',
 'panel/templates/panel/client_menu.html': '975c674b9251e6db1b1ede3fc27a919bee974edb2e7a07fb57065ea771a410c0',
 'panel/templates/panel/clients.html': 'a4bec3cf99ff7f0fe5bbb510282c8d6755e5ee4858bc216ea98ef6872bba5def',
 'panel/templates/panel/removal.html': 'cd5b139429947577a17147ae57030e99495a210ca017fd45a6c4599457c71abf',
 'panel/templates/panel/settings.html': '4795934823446b7c295cbec3c014e7b0eaa18f4bdf62484d0027fc393162cd2c',
 'panel/templates/panel/wg_login.html': 'a1241cbb6ab5cb15ed9dece7792289aa0eaab32b87f8f68f6868bd4044c5b406',
 'panel/urls.py': '7059e1fb5daca15b8238bd11370310778b7f60f63b4089a50dd336933c949fba',
 'panel/wg_firewall.py': '76ac00e99dbdde024501b16d0a18881b3da5f71cc3cec4c58119e33bc31431b6',
 'panel/wireguard.py': 'cc3d65b08d9082d2adfea299878142faa93c82425c8ba13fa4e526892ce16477'}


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


FINALIZE = 'from hashlib import sha256\nfrom django.utils import timezone\nfrom panel.models import WireGuardPeer, Router, WireGuardLease, Connection, ManagedPermit, LocalApp\nfrom panel.wg_firewall import peer_lock\nfrom panel.wireguard import synchronize, capacity\n\npending = list(WireGuardPeer.objects.filter(router__owner__username="admin", deleting=True)\n               .select_related("router__wireguardlease").order_by("pk"))\nidentity = [(p.pk, p.router_id, p.public) for p in pending]\nif len(identity) != 4 or sha256(repr(identity).encode()).hexdigest() != GROUP:\n    raise RuntimeError("Pending group changed")\nremaining = set(WireGuardPeer.objects.filter(deleting=False).values_list("pk", "router_id", "public"))\nif any(p.firewall_enabled or p.apps.exists() or not p.permits.exists() or not p.firewall_checked_at\n       or p.profile_cleanup != "requested" or not p.enabled or not p.registered or p.tunnel[0]=="online"\n       for p in pending):\n    raise RuntimeError("Pending revocation state changed")\nleases = [p.ip for p in pending]\nfor p in pending:\n    with peer_lock(p.ip):\n        synchronize(p.router, "delete-client", offline_key=p.public)\nif set(WireGuardPeer.objects.values_list("pk", "router_id", "public")) != remaining:\n    raise RuntimeError("Unexpected peer inventory")\nids = [r for _,r,_ in identity]\nkeys = [k for k,_,_ in identity]\nif (Router.objects.filter(pk__in=ids).exists() or Connection.objects.filter(router_id__in=ids).exists()\n        or ManagedPermit.objects.filter(peer_id__in=keys).exists() or LocalApp.objects.filter(peer_id__in=keys).exists()\n        or WireGuardLease.objects.filter(ip__in=leases, router=None, released_at__isnull=False).count()!=4):\n    raise RuntimeError("Unexpected residual records")\nstats = capacity()\nprint("Confirmed server removals", len(ids), "remaining", len(remaining), "attached", stats["attached"],\n      "reserved", stats["reserved"], "free", stats["free"], flush=True)\n'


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
    healthy(host, b"wireguard-client-ui-18")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    changes = {name: SOURCE / name.replace("staticfiles/", "panel/static/", 1) for name in PREVIOUS}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/pwa.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0032_ssh_result.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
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
    print("Verified 89f025e release baseline and", slots, "AmneziaWG slots", flush=True)
    group = "e4d196be8e68d06eaf7471d2c60979f3d89ea3f1ea856195386219f0bc63a2f1"
    production = app == Path("/srv/keenetic-router-manager")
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
                if production:
                    targets = copy.execute("""
                        SELECT p.id, p.router_id, p.public FROM panel_wireguardpeer p
                        JOIN panel_router r ON r.id=p.router_id JOIN panel_user u ON r.owner_id=u.id
                        WHERE u.username='admin' AND p.deleting=1 ORDER BY p.id""").fetchall()
                    check(len(targets) == 4 and hashlib.sha256(repr(targets).encode()).hexdigest() == group,
                          "Pending clients changed")
                    removed = {key for _, _, key in targets}
                    peers = {row[0] for (_, field), rows in state.items() if field == "allowed-ips" for row in rows}
                    check(removed <= peers and len(peers) == 9, "Unexpected active peer set")
                    check(copy.execute("SELECT COUNT(*) FROM panel_wireguardpeer WHERE deleting=1").fetchone() == (4,),
                          "Other pending jobs")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                reference = target if PREVIOUS[name] else app / "panel/templates/panel/router.html"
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
                   "[get_template('panel/' + n + '.html') for n in ('settings','removal','wg_login','ip_copy','tunnel_state','client_menu','create_dialog','wg_entry','icons','proxy_entry','wireguard','wg_ssh_result','app_form','app_launcher','router','wg_certificate_name','wg_guide','base','access','wg_progress','clients')]",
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
            print("Panel and workers verified", flush=True)

        except BaseException:
            if applied:
                quiesce()
                for name in reversed(applied):
                    target = app / name
                    if PREVIOUS[name] is None:
                        target.unlink()
                    else:
                        replace(target, (backup / name).read_bytes(), backup / name)
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
            healthy(host, b"wireguard-client-ui-18")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
        # Irreversible user-confirmed server removals start only after the new
        # release passes its health checks. Never restore revoked keys on failure.
        try:
            if production:
                handshakes = {}
                for dev in devices:
                    for line in run("awg", "show", dev, "latest-handshakes").splitlines():
                        key, stamp = line.split()
                        handshakes[key] = int(stamp)
                check(all(key in handshakes and time.time() - handshakes[key] > 180 for key in removed), "Peer reconnected")
                manage("shell", "-c", "GROUP=" + repr(group) + "\n" + FINALIZE, database=DB)
                expected = {}
                for key, rows in state.items():
                    keep = [r for r in rows if key[1] != "allowed-ips" or r[0] not in removed]
                    if keep:
                        expected[key] = keep
                check(snapshot() == expected, "Unexpected kernel peer set")
                state = expected
                print("Verified exactly four key revocations; other peers and hub unchanged", flush=True)
        finally:
            run("systemctl", "start", *timers)
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("awg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("AmneziaWG peers:", len(times), "fresh handshakes:", fresh, flush=True)


    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units, *timers]), "Service check")
    healthy(host, b"wireguard-client-ui-18")
    proxy_check()
    verify()
    check(all((app / name).read_bytes() == src.read_bytes() for name, src in changes.items()), "Release mismatch")
    print("Removal 502850c files, traffic, onboarding, panel, proxy, AmneziaWG services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
