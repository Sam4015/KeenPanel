"""One-time KeenPanel client card update without database migration on the existing hub."""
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
PREVIOUS = {'panel/management/commands/check_status.py': 'c725eaca798ed35479ff12c2764d6ed763c42e8c8f4ccd494618e71681132945',
 'panel/network_summary.py': 'ba986c4542dc045565679e1a88107cc273fb426f05cdfa624b3d0d5fcbedd459',
 'panel/static/panel/traffic.css': '79e959e14d92136bb1a27432a096b224dda4fd3ffbb7776288587da8ec6fae6a',
 'panel/static/panel/traffic.js': 'db8c578728dab37f0f290515a51400b1d1422d90094a3f1378fe2fa320c2bc8a',
 'panel/templates/panel/icons.html': '17685085cd6367b60688fa4452e31f32b1c89f8e935eb8d59859777497f7238b',
 'panel/templates/panel/load_history.html': 'd70054fa0529ce344a9445dcb42a9bb8cc99248e1f532b45a7d6c023488fc5c1',
 'panel/templates/panel/local_network.html': '2868fedf70c2b5ab6eb6b9f3eda64447d539ad95293424f730943443447faf86',
 'panel/templates/panel/router.html': '77e4ac6081109edb94905db78b1cf7ba0a881e909a443d4c0f1b4aee956782cd',
 'panel/traffic.py': '8be581b27cce92128303d7404dbfec525a577510fcdc57c1ba8c9fe824ea2915',
 'panel/urls.py': 'ae27beaf1ac526338b35c0000f44d8ef5c3d910f1910c992c7878ee9e34c082e',
 'staticfiles/panel/traffic.css': '79e959e14d92136bb1a27432a096b224dda4fd3ffbb7776288587da8ec6fae6a',
 'staticfiles/panel/traffic.js': 'db8c578728dab37f0f290515a51400b1d1422d90094a3f1378fe2fa320c2bc8a'}
REMOVED = 'panel/templates/panel/load_history.html'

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
    changes = {name: SOURCE / name.replace("staticfiles/", "panel/static/", 1) for name in PREVIOUS if name != REMOVED}
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/notifications.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0035_client_network_history.py", "panel/templates/panel/removal_notice.html", "settings.py"]:
        check((app / name).read_bytes() == (SOURCE / name).read_bytes(), "Unexpected " + name)
    for name in PREVIOUS:
        target = app / name
        check(target.resolve() == target and not target.is_symlink(), "Unexpected path " + name)
        expected = PREVIOUS[name]
        check(target.stat().st_uid == 0, "Unexpected ownership " + name)
        check(hashlib.sha256(target.read_bytes()).hexdigest() == expected, "Unexpected version " + name)
        dest = backup / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, dest)
        check(dest.read_bytes() == target.read_bytes(), "Backup mismatch")
    print("Verified 0b1b128 baseline for network dashboard files and published assets and", slots, "AmneziaWG slots", flush=True)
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
                replace(target, src.read_bytes(), target)
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if name.startswith("panel/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            manage("check", database=staged)
            manage("migrate", "--check", database=staged)
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "from panel.models import Connection; from panel import network_summary; "
                   "cards=[network_summary.dashboard(c) for c in Connection.objects.all() if c.interfaces_data]; "
                   "assert all('load' not in x and 'has_load' not in x for x in cards); "
                   "tpl=get_template('panel/router.html').template.source; "
                   "assert 'load_history' not in tpl and 'router-load' not in tpl and 'local_network' in tpl and 'uptime_display' in tpl; "
                   "print('Validated card summaries without load gauges:',len(cards),'WAN:',sum(bool(c.get('wan')) for c in cards),'LAN:',sum(bool(c.get('lan')) for c in cards))",
                   database=staged)
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in staged records")
            verify()
            run("systemctl", "restart", PANEL)
            healthy(host, b"wireguard-client-ui-23")
            check_public_ui()
            if slots == 32:
                for asset in ("traffic.css?v=5", "traffic.js?v=7"):
                    result = run("curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                                 "-fs", "--max-time", "8", f"https://{host}/static/panel/{asset}")
                    check(result == (SOURCE / "panel/static/panel" / asset.split("?")[0]).read_text().strip(),
                          "Unexpected published traffic asset")
            proxy_check()
            check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units]), "Service check")
            verify()
            check((app / REMOVED).read_bytes() == (backup / REMOVED).read_bytes(), "Template changed")
            (app / REMOVED).unlink()
            applied.append(REMOVED)
            print("Panel and workers verified", flush=True)
        except BaseException:
            if applied:
                for name in reversed(applied):
                    target = app / name
                    replace(target, (backup / name).read_bytes(), backup / name)
                run("systemctl", "restart", PANEL)
            healthy(host, b"wireguard-client-ui-23")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("awg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("AmneziaWG peers:", len(times), "fresh handshakes:", fresh, flush=True)


    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units]), "Service check")
    healthy(host, b"wireguard-client-ui-23")
    proxy_check()
    verify()
    check(all((app / name).read_bytes() == src.read_bytes() for name, src in changes.items()), "Release mismatch")
    print("KeenPanel 60e9f85 files, traffic, onboarding, panel, proxy, AmneziaWG services and peers verified", flush=True)
    if app == Path("/srv/keenetic-router-manager"):
        manage("shell", "-c", INITIAL, database=DB)


INITIAL = r"""# First LAN readings on the existing hub only. Use the same validated connection as the sampler.
from time import time
from panel.models import Connection
from panel import network_summary as net, traffic
from panel.management.commands.check_status import connection_opener, probe_interfaces
from panel.wg_onboarding import login_lock
from panel.management.commands.collect_traffic import profile

peers = list(Connection.objects.filter(wg_peer__enabled=True, wg_peer__registered=True,
    wg_peer__deleting=False).values_list("pk", "wg_peer_id"))
if len(peers) == 5:
    for pk, peer_id in peers:
        try:
            with login_lock(peer_id):
                c = profile(pk)
                if (not c or c.wg_peer_id != peer_id or not traffic.available(c)
                        or c.network_snapshots.filter(stamp__gt=int(time())-900).exists()):
                    continue
                opener = connection_opener(c, purpose="Первый замер локальной сети")
                interfaces = probe_interfaces(c, opener=opener, timeout=6).get("interfaces")
                if not interfaces:
                    continue
                c.interfaces_data = interfaces
                _, reply = traffic._sample(c, opener, scheduled=True)
                hosts = net.read_hosts(reply, interfaces)
                current = profile(pk)
                if hosts is not None and current and traffic.available(current) and traffic.identity(c)==traffic.identity(current):
                    if not current.network_snapshots.filter(stamp__gt=int(time())-900).exists():
                        # This read is independent of uptime/CPU diagnostics and does not change checked_at.
                        current.interfaces_at = None
                        net.save_snapshot(current, int(time()), hosts)
        except Exception as exc:
            print("Initial LAN check skipped:",type(exc).__name__)
    cards=[net.dashboard(profile(pk)) for pk, _ in peers]
    print("Network summaries: WAN, LAN, device ranking:", *(sum(bool(c.get(k)) for c in cards) for k in ("wan","lan")),
          sum(bool(c.get("lan") and c["lan"]["top"]) for c in cards))
    hosts=[h for pk, _ in peers for h in (profile(pk).network_snapshots.order_by("-stamp").values_list("hosts",flat=True).first() or {}).values() if h["online"]]
    print("Active devices, resolved bands, wired, nonzero counters:", len(hosts),
          sum(h["medium"] in ("2.4","5","6") for h in hosts),sum(h["medium"]=="lan" for h in hosts),
          sum(bool(h["counts"] and sum(h["counts"])) for h in hosts))
"""

if __name__ == "__main__":
    os.umask(0o077)
    main()
