"""One-time notification and RCI schedule update on the existing hub."""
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
PREVIOUS = {'panel/context_processors.py': '342f3eb5dfff056d0d15cb357204ea4809864603bc46b783a1f80a5c4233bc35',
 'panel/management/commands/check_status.py': '7bd74c1960f4021714b1bb39c3f274ef967e1cbf9dc1d147d956795cca58e8df',
 'panel/management/commands/collect_traffic.py': 'ac8c31ad1f35b8415b870dadb2334cabff7bcd6ae2112ef5efe9395a117d62fa',
 'panel/management/commands/wg_check.py': 'dbca4e3318781f4f6e8e73ede9382cb7f15a62b6b549c30ab5e4415fafef2372',
 'panel/management/commands/wg_onboard.py': 'cfcddf0edc7cdbf4ddcda05fe73624d171719f32ced41b6fcf87bc1a5900e110',
 'panel/migrations/0029_panel_events.py': None,
 'panel/models.py': '40319dcd513c5687b95f4c2acb72e64df714dbfdec49512ca32d4a61853be4b8',
 'panel/notifications.py': None,
 'panel/static/panel/app.css': '042f9f789057f0d55aaa940c78b6a7e8ba08266bdfd4741be9d08b046de2ed15',
 'panel/static/panel/app.js': 'a9137869e537017ac7108525edc08748025cf17a90637da3feb370b2b8fb488e',
 'panel/static/panel/traffic.js': '483f3ab8d286423acc16dec2195724a6943d48c3a20882b0c70b430f74f679ad',
 'panel/templates/panel/base.html': '5cdc0fd57b4796b387bd75d567a4cf67e311f1d486a47d115ca1280a0507ecea',
 'panel/templates/panel/clients.html': 'fc0f2c305034b4fc3042962f2313e1bb2c8097172905141579d32d2217790da2',
 'panel/templates/panel/notifications.html': None,
 'panel/templates/panel/removal.html': '1bd7a5f8b83b081069d9213a79c7534b302e8f8bbc84536a98b9f029dc6bafba',
 'panel/templates/panel/router.html': '7055aa882daa25ce4f1d40522c7688b4a73dc5ebbcddcdb3e0aba89730adce5a',
 'panel/templates/panel/settings.html': 'ff7f1233b339925cfde2d27384a41dc6d7d57fe489e96776ff0671c1ab490ff4',
 'panel/traffic.py': '8e087cb23393792ead80d86e01cf39b781c4630da002602214a8f6dbfa004322',
 'panel/urls.py': '12ada511c5daeffccccaafa6baf7a62ff32a2c0bd8fcd14f3a9d3a4d5ff3e751',
 'panel/wg_acl.py': 'e3501303afeb9cc17db4635f62872ad082d62c57ac941caa1256230827882ea0',
 'panel/wg_firewall.py': 'ddebb624be0cb321383b8ea63176e3cb66b509b9bdae598889fc0c6ecbc2b012',
 'panel/wg_proxy.py': '5361ec1bc4349777b7f9a70b7aa200dfd9c549d300cdee459f392d8a80cdb493',
 'panel/wg_views.py': '2ecbc9b40ef09695f059ad66212389a92112974c5ad066d88c10951a919d1a7c',
 'panel/wireguard.py': '0df0925f412c5ec543d5069ed59d8935b14efcb7f7d570d24a4571798be64ce6'}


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
    for asset in ("app.js", "app.css", "traffic.js"):
        changes["staticfiles/panel/" + asset] = SOURCE / "panel/static/panel" / asset
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/wg_rejoin.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0028_wg_rejoin.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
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
                      == ("0028_wg_rejoin",), "Need migration 0028")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                reference = app / ("staticfiles/panel/app.js" if name.startswith("staticfiles/")
                                   else "panel/migrations/0028_wg_rejoin.py")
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
            manage("migrate", "panel", "0029", "--noinput")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "from panel.management.commands.wg_onboard import Command; "
                   "from panel.models import PanelEvent; from panel.notifications import center; "
                   "assert not PanelEvent.objects.exists(); "
                   "[get_template('panel/' + n + '.html') for n in ('notifications','router','client_menu','wg_guide','base','access','app_launcher','app_form','wg_entry','wg_setup','wg_progress','clients','overview')]")
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0029_panel_events",), "Missing migration 0029")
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
            print("Switched to validated schema 0029", flush=True)
            verify()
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
            if applied or swapped:
                quiesce()
                if swapped:
                    os.replace(prior, DB)
                    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                        check(audit(db) == counts, "Rollback counts")
                        check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                              == ("0028_wg_rejoin",), "Rollback schema")
                    print("Restored previous schema 0028", flush=True)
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
        for timer in timers:
            print("Interval", timer, run("systemctl", "show", timer, "-p", "TimersMonotonic", "--value").split(";")[0])
        # Counts only. Separate past statistics reads from successful web logins.
        print("NC-1812 prior samples, five-minute gaps, ten-minute gaps, near 20:08 / 20:18 MSK:",
              db.execute("""
                WITH intervals AS (
                    SELECT stamp, stamp - lag(stamp) OVER (PARTITION BY connection_id ORDER BY stamp) AS delta
                    FROM panel_trafficframe f JOIN panel_connection c ON c.id=f.connection_id
                    WHERE c.device_model LIKE '%1812%' AND c.wg_peer_id IS NOT NULL AND stamp >= unixepoch()-7200
                )
                SELECT count(*),sum(delta BETWEEN 290 AND 310),sum(delta BETWEEN 590 AND 610),
                       sum(abs(stamp-unixepoch('2026-12-26 17:08:25'))<45),
                       sum(abs(stamp-unixepoch('2026-12-26 17:18:25'))<45) FROM intervals
              """).fetchone())
        print("Initial login events and live watches:", db.execute(
              "SELECT (SELECT count(*) FROM panel_panelevent WHERE level='login'),"
              "(SELECT count(*) FROM panel_trafficwatch WHERE until>unixepoch())").fetchone())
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
                        WHEN p.firewall_message LIKE '%отпечаток%' THEN 'acl_fingerprint'
                        WHEN p.firewall_message LIKE '%привязку TCP%' THEN 'acl_binding'
                        WHEN p.firewall_message LIKE '%параметры правила TCP%' THEN 'acl_rule'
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
    healthy(host, b"firmware-status-20261212-v8-client-ui-20")
    proxy_check()
    verify()
    print("Traffic, onboarding, panel, proxy, WireGuard services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
