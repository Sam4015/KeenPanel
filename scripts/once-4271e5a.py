"""One-time verified TLS re-enrolment update on the existing hub."""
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
PREVIOUS = {'panel/management/commands/check_status.py': 'e1d7e46d8707e66468762a286f1a0e71ef6c8e2360c48c496fb2c5eb1947eb6f',
 'panel/migrations/0028_wg_rejoin.py': None,
 'panel/models.py': '66e99cc7ed08704dbf567182d675586a6dc2b46f9270c14f96a6bcbe91b9b2c4',
 'panel/templates/panel/client_menu.html': 'cfb696b1d13bbe259a283335ca4a4171f26a7e83f4260178c2ac78e44856d7ca',
 'panel/templates/panel/router.html': '994305fbdde9acca36fcebd82b8b39205c2c1332b080f1ef87bd85d543008777',
 'panel/templates/panel/wg_guide.html': '64ae24152740fd14f0e830c88ea5ff5d3da189d7bdd115d9644b07de46b05097',
 'panel/urls.py': '579dc25cb165323e43507651c1c7a522c573e86d34f9092bdce2f59bc3c12224',
 'panel/wg_pairing.py': None,
 'panel/wg_rejoin.py': None,
 'panel/wg_removal.py': '5805b504dd8160da3f72754ab70fb7d54f774b8752981d102662849de35753cd',
 'panel/wg_setup.py': 'edc5e240e7de616e0650b463d319ef3aeee49f64acfd3a01abc788f6d3b89a3d',
 'panel/wg_transport.py': '4dd70d3514a8dc4e8502827c006949b943b3feb421062c3e3af8bed745d6147c',
 'panel/wg_views.py': '95581258384757606d0c46bcbcfc942072cd9a934fde4740a755344796293d56',
 'panel/wireguard.py': '1a0b8b8901b79566c69b8b580d123e028c2939f0a8bfc771e63fd42a9ab2db99'}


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
    healthy(host, b"firmware-status-20261212-v8-client-ui-19")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    changes = {name: SOURCE / name for name in PREVIOUS}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/wg_firewall.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0027_wg_initial_checks.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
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
    swapped = False

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "wandeny", "proxygrant", "trafficframe", "trafficwatch")]

    def manage(*args):
        # Drop privileges before loading application code. Reuse the live service settings.
        variables = {k.decode(): v.decode() for k, v in live.items() if k.startswith((b"KEENETIC_", b"WG_"))}
        variables.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", KEENETIC_DATABASE=str(staged))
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

    with (tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage,
          tempfile.TemporaryDirectory(prefix="original-", dir=DB.parent) as original):
        prior = Path(original) / "prior.sqlite3"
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
                      == ("0027_wg_initial_checks",), "Need migration 0027")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                reference = app / ("staticfiles/panel/app.js" if name.startswith("staticfiles/")
                                   else "panel/migrations/0027_wg_initial_checks.py")
                replace(target, src.read_bytes(), target if target.exists() else reference)
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if name.startswith("panel/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            shutil.copyfile(backup / "data.sqlite3", staged)
            staged.chmod(0o600)
            shutil.chown(staged, USER, USER)
            shutil.chown(stage, USER, USER)
            manage("check")
            manage("migrate", "panel", "0028", "--noinput")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "from panel.management.commands.wg_onboard import Command; "
                   "from panel.wg_rejoin import choices; "
                   "from panel.wg_pairing import match; "
                   "from panel.models import Connection, WireGuardPeer, RouterCertificate; "
                   "assert not RouterCertificate.objects.exists() and not WireGuardPeer.objects.filter(keep_certificate=True).exists(); "
                   "assert not Connection.objects.exclude(wg_tls_identity='').exists(); "
                   "[get_template('panel/' + n + '.html') for n in ('router','client_menu','wg_guide','base','access','app_launcher','app_form','wg_entry','wg_setup','wg_progress','clients','overview')]")
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0028_wg_rejoin",), "Missing migration 0028")
                db.execute("ATTACH DATABASE ? AS old", (f"file:{DB}?mode=ro",))
                for table in ("panel_wireguardpeer", "panel_connection", "panel_managedpermit", "panel_wandeny", "panel_localapp",
                              "panel_wireguardlease", "panel_router", "panel_user", "panel_panellink", "panel_proxygrant"):
                    columns = ",".join('"' + row[1].replace('"', '""') + '"' for row in
                                       db.execute(f"PRAGMA old.table_info({table})"))
                    check(columns and not db.execute(f"SELECT {columns} FROM old.{table} EXCEPT "
                                                     f"SELECT {columns} FROM main.{table} LIMIT 1").fetchone(),
                          "Existing rows changed in " + table)
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as live_db:
                check(audit(live_db) == counts, "Unexpected changes in live data")
            for path in (DB, staged):
                check(not any(Path(str(path) + ext).exists() for ext in ("-wal", "-shm", "-journal")), "Database busy")
            verify()
            os.link(DB, prior)
            os.replace(staged, DB)
            swapped = True
            print("Switched to validated schema 0028", flush=True)
            verify()
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"firmware-status-20261212-v8-client-ui-19")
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
            if applied or swapped:
                quiesce()
                if swapped:
                    os.replace(prior, DB)
                    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                        check(audit(db) == counts, "Rollback counts")
                        check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                              == ("0027_wg_initial_checks",), "Rollback schema")
                    print("Restored previous schema 0027", flush=True)
                for name in reversed(applied):
                    target = app / name
                    if (backup / name).exists():
                        replace(target, (backup / name).read_bytes(), backup / name)
                    else:
                        target.unlink(missing_ok=True)
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
            healthy(host, b"firmware-status-20261212-v8-client-ui-19")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("wg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


    # Read only aggregated health indicators. No router logins.
    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
        print("Pending deletions:", db.execute("SELECT COUNT(*) FROM panel_wireguardpeer WHERE deleting=1").fetchone()[0])
        print("Active WG management profiles, online, HTTPS:", db.execute(
            "SELECT count(*),sum(status='online'),sum(endpoint LIKE 'https://%') "
            "FROM panel_connection WHERE wg_peer_id IN (SELECT id FROM panel_wireguardpeer WHERE deleting=0)").fetchone())
        # Diagnose waiting cleanup without logging names, addresses, keys or free-form messages.
        for flags in db.execute("""
            SELECT p.enabled, p.registered, coalesce(unixepoch(p.handshake) > unixepoch()-180,0),
                   coalesce(unixepoch(p.firewall_checked_at) > unixepoch()-300,0),
                   (SELECT count(*) FROM panel_managedpermit WHERE peer_id=p.id),
                   c.id IS NOT NULL, c.status='online', c.wg_tls_pin='pending',
                   CASE WHEN p.firewall_message LIKE 'Сверка не завершена%' THEN 'access'
                        WHEN p.firewall_message LIKE 'Правило или привязка%' THEN 'acl_conflict'
                        WHEN p.firewall_message LIKE 'Не удалось проверить правила%' THEN 'acl_unknown'
                        WHEN p.firewall_message LIKE 'Не найден единственный%' THEN 'interface'
                        WHEN p.firewall_message LIKE 'Изменение не подтверждено%' THEN 'write'
                        WHEN p.firewall_message LIKE 'Туннель недоступен%' THEN 'tunnel'
                        WHEN p.firewall_message LIKE 'Удаление отложено%' THEN 'revocation'
                        WHEN p.firewall_message LIKE 'Настройте HTTPS%' THEN 'setup'
                        WHEN p.firewall_message LIKE 'RCI вернул пустой%' THEN 'empty'
                        ELSE 'other' END
            FROM panel_wireguardpeer p
            LEFT JOIN panel_connection c ON c.wg_peer_id=p.id
            WHERE p.deleting=1
        """):
            print("Cleanup: enabled registered handshake_recent attempted_recent permits rci online pending stage:", flags)
        print("Active clients:", db.execute("SELECT COUNT(*) FROM panel_router WHERE id NOT IN "
              "(SELECT router_id FROM panel_wireguardpeer WHERE deleting=1)").fetchone()[0])
    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units, *timers]), "Service check")
    healthy(host, b"firmware-status-20261212-v8-client-ui-19")
    proxy_check()
    verify()
    print("Traffic, onboarding, panel, proxy, WireGuard services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
