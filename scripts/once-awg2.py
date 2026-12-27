"""One-time transition from a1c6493. Run only on a verified managed installation."""
import fcntl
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
LIB = Path("/usr/local/lib/keen-wg")
OLD_MARK = b"client-ui-20"
NEW_MARK = b"client-ui-21"
PREVIOUS = {'deploy/wireguard/awg2.py': None,
 'deploy/wireguard/hub.py': '4079a645db267f743fb815721f2a4673188dcb7e00e130962e081dcbb9e12f2f',
 'deploy/wireguard/keen-wg-onboard.service': 'bcd3d596af5090b35e75d8e33b3d34e863e09cd59449e4009afabf7f483a4d35',
 'deploy/wireguard/keen-wg.service': '5fd58746922d650ed44b6154cbe5383ec266f5d68bb177cfd25b39c673dd42f5',
 'panel/client_summary.py': 'f59ece5b1a25963c1f23b5faea4caf2fc01be25aa7ba99b590dfa34534da81db',
 'panel/management/commands/check_status.py': 'f03653d37d7931cd15464a4bcba61871033572a484669244ffc94d7330cd9c0d',
 'panel/management/commands/wg_onboard.py': '3aa23a504d5094fd0ba8003a42d3b97741eb08138cab8e6dc6c0ccd29a4103c8',
 'panel/migrations/0030_awg_profile_labels.py': None,
 'panel/models.py': 'a7467b99a2a82cac6038cd22513256b3adbaa4db9fd9c662e16a5d031ae2a82d',
 'panel/static/panel/app.css': 'a2e894901202bd655aaadac93fece2b97ec1c1075e163aa216740841da4ffd80',
 'panel/static/panel/app.js': '00a238b5bfc21583c95aa88560d9d87d2f63166e2c88511483a218e6ba9b8cfc',
 'panel/templates/panel/access.html': '8af9eed3a6f4567822c372fcc3c1a6f10e1530dfb1a4542ab9f95ddef15dd417',
 'panel/templates/panel/app_form.html': '450a4a2b241e02391f144563efcb514dfb88c30089ecbeda4bc3a8d323694411',
 'panel/templates/panel/app_launcher.html': '9bc977e37bb68442125621ffab0a2d9cb3bb692b9159c5fa09363ce1e2393c29',
 'panel/templates/panel/app_options.html': '7d3116f44e2825db641d5af27171b79d384b5343e33cff3cce8b84d11c6deac1',
 'panel/templates/panel/base.html': 'd5f7e89fbc657880971252473329ebbc324352784dc05d4946e91b0c869a1056',
 'panel/templates/panel/client_menu.html': '185f05b00e61bb8c945bdd764ed244222de9e9751ad017eae6daa9f7dd41d32d',
 'panel/templates/panel/clients.html': 'cee466bc8ae4b6c2d3abc994abd656b0babe0dff99a4280344b78c34b9204c92',
 'panel/templates/panel/connection_delete.html': 'f7bd6ed523e4d7800d779c9c25376df85172ca4e1b973e7057b0086669ba7739',
 'panel/templates/panel/create_dialog.html': '56754e9c68500f5bd1d1fcafd424cf9a2010c622f3e3e9ad518cccccd68d022c',
 'panel/templates/panel/download.html': '88515421fdc87dc4b58fa9d1f0980a1c79958ce4654188b8d3a8c0acf55f4263',
 'panel/templates/panel/ip_choices.html': 'b3b2583b728247470508927af0729f7f7ee582a66db7ad6f4b61aa6fe5d0d8fd',
 'panel/templates/panel/panels.html': '4a9cf61a8488eb68c3422cd36a9119945f167ffeb47abf957bd7d8f25400d267',
 'panel/templates/panel/proxy_entry.html': '9062f02ecd5faecafc641eb43badd3207800df3ee32b705a259bc349e511e135',
 'panel/templates/panel/removal.html': 'fbb5108876ee730439dd0746bb2ec875855cb9c63af78080dbfbdf597abf0fdf',
 'panel/templates/panel/router.html': '4ea6f6811471db32ddaf98355aa8d67d844d0c8021a07f224d093acad5e4eb72',
 'panel/templates/panel/settings.html': '0eadc5026d49ba90a820ccd406e7c5ef80d9583d477caff0a4a8a2e923e8caed',
 'panel/templates/panel/wg_certificate_name.html': 'a3941a218d5ca8b70d645eeaa1885d6d4e8eb048b027daaa7234ac15bede02e5',
 'panel/templates/panel/wg_entry.html': '25ec57b3e94399596f9ffa894d42f91eacdf4199c2f4a24da130cba4e0e24265',
 'panel/templates/panel/wg_guide.html': 'de9796753dea96a440026ba1b0317874e8e65afa1f831f0ae8d9cf94d1113964',
 'panel/templates/panel/wg_login.html': '67a6c12d9ca6b337e09ebbf1817124d6f544a3fe842ee9b1b82b3b631a2b0b50',
 'panel/templates/panel/wg_progress.html': '1b7954ea05b5fb62dcdf1546dbbcab0b7bda0a4dd42392fef1cf399a9f4e4327',
 'panel/templates/panel/wg_setup.html': '76878334cf972e59ccdff185e54698e81c7e5c4b3514df82fd74ebbe64d0a5a2',
 'panel/templates/panel/wireguard.html': 'b076ddac3a5e69558bc30883d95a26283f20f1e54f8af2ff9e7e1807922a44e8',
 'panel/urls.py': 'a1b4528ce9c1d8719b5af14829a0409aac0ae0404e01556d30923c43c7579441',
 'panel/wg_acl.py': 'de28854da2b1c6d8815ab6067cd6306ba153d5c4bd61e9cc99aee642678b8b84',
 'panel/wg_config.py': '63150bbe77396ff3fe09b466e4597e4e6d1f468ddc273d4551dcb395950909d1',
 'panel/wg_firewall.py': '2ffe0c3b2badcee426fbda6ae3ad5e97a61588f4b2768a94900885f5ab4ca5dd',
 'panel/wg_health.py': '22579cbd3ef372abb23c00e3da751f0788e6b314505ca792ef40a246c7358a8b',
 'panel/wg_pairing.py': '91f4d1c2975b5e2b80230385716a94e860f6db3b180b0655aea03477aa2f8b25',
 'panel/wg_proxy.py': 'c9ea5967701918c2714a820156de97a8edacf93ad3b3593ad9c41083b1e627ef',
 'panel/wg_removal.py': '5f2204531ba2f5166e17fccc40b8a4c424e97b63347c54db52da6a4214458684',
 'panel/wg_setup.py': '24e5ce2eeeaf8f74ce12b450aeb0ca6ed41d99086f3915048a243891be76aae6',
 'panel/wg_transport.py': '0d215faa73e517fbe18d07a29317a14866133ecfcd93235ff72f4fafba54220c',
 'panel/wg_upgrade.py': 'e495d803d3d2e580f64da97260e1d7afd61a13deb4993d52f3108329505c6649',
 'panel/wg_views.py': 'ba549058e99f55bd4619a31f701016bf2672d3b9a8e0a440c3713ef1a4afb1a2',
 'panel/wireguard.py': '4c1cff2a51da59ae673d8e90b811eea293f0c03a6b93ea368ad8dae78a78784e'}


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


# Only used while workers are stopped. Try the normal, ownership-checked
# revocation once. An unreachable router cannot block explicit server removal.
FINALIZE = """
from django.db import transaction
from panel.models import WireGuardPeer, Router, RemovalResult
from panel.wg_firewall import sync_firewalls
from panel.wireguard import synchronize
peer = WireGuardPeer.objects.get(deleting=True, firewall_enabled=False)
pk, rid, public = peer.pk, peer.router_id, peer.public
if peer.keep_certificate:
    peer.keep_certificate = False
    peer.save(update_fields=["keep_certificate"])
print("Owned ACLs before cleanup:", peer.permits.count(), "peer online:", peer.tunnel[0]=="online")
sync_firewalls(pk)
with transaction.atomic():
    if WireGuardPeer.objects.filter(pk=pk).exists():
        peer = WireGuardPeer.objects.get(pk=pk, router_id=rid, public=public, deleting=True, firewall_enabled=False)
        if peer.apps.exists():
            raise RuntimeError("Unexpected active apps")
        print("Router cleanup unconfirmed. Outstanding ACL records:", peer.permits.count())
        peer.permits.all().delete()
        peer.profile_cleanup = RemovalResult.UNAVAILABLE
        peer.save(update_fields=["profile_cleanup"])
        synchronize(peer.router, "delete-client")
    else:
        print("Normal removal finished")
if Router.objects.filter(pk=rid).exists() or WireGuardPeer.objects.filter(public=public).exists():
    raise RuntimeError("Removal incomplete")
"""


def main():
    app, env, backup = map(Path, sys.argv[1:])
    check(os.geteuid() == 0 and active(PANEL), "Panel must be active")
    check(run("systemctl", "show", PANEL, "-p", "User", "--value") == USER, "Unexpected user")
    check(app == Path(run("systemctl", "show", PANEL, "-p", "WorkingDirectory", "--value")), "Unexpected app")
    check(backup.is_dir() and not backup.is_symlink() and backup.stat().st_uid == 0
          and backup.stat().st_mode & 0o077 == 0 and not any(backup.iterdir()), "Need empty private backup")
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

    def snapshot(tool):
        # Normalize the slightly different allowed IP separators of wg and awg.
        values = {}
        for field in ("listen-port", "public-key", "allowed-ips"):
            for line in run(tool, "show", "all", field).splitlines():
                dev, *parts = line.replace(",", " ").split()
                if dev in devices:
                    values.setdefault((dev, field), []).append(tuple(sorted(parts)))
        check(all((dev, field) in values for field in ("public-key", "listen-port")
                  for dev in devices), "Unexpected hub layout")
        return values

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

    state = snapshot("wg")
    proxy_check()
    healthy(host, OLD_MARK)
    helper = LIB / "hub.py"
    profile = LIB / "awg2.py"
    check(helper.resolve() == helper and helper.stat().st_uid == 0 and not os.path.lexists(profile)
          and hashlib.sha256(helper.read_bytes()).hexdigest() == PREVIOUS["deploy/wireguard/hub.py"],
          "Unexpected privileged helper")
    # Copy the encrypted hub credential, never decrypt it into the backup.
    for path in (helper, Path(env), Path("/etc/keen-wg/hub.env"), Path("/etc/keen-wg/panel.env"),
                 Path("/etc/keen-wg/hub.cred")):
        check(path.is_file() and not path.is_symlink() and path.stat().st_uid == 0, "Unsafe settings path")
        shutil.copy2(path, backup / path.name)
    check(shutil.which("awg") and Path("/sys/module/amneziawg").is_dir(), "AmneziaWG not ready")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    changes = {name: SOURCE / name for name in PREVIOUS}
    changes["staticfiles/panel/app.js"] = SOURCE / "panel/static/panel/app.js"
    changes["staticfiles/panel/app.css"] = SOURCE / "panel/static/panel/app.css"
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

    def stop_hub():
        run("systemctl", "stop", "keen-wg-sync.socket")
        run("systemctl", "stop", "keen-wg.service")
        check(not any(Path("/sys/class/net", dev).exists() for dev in devices), "Old link still present")

    def start_hub(tool):
        run("systemctl", "start", *units[:2])
        manage("wg_sync", database=DB)
        check(snapshot(tool) == state, "Ports, keys or peer mappings changed")
        print("Verified hub identity and peer mappings", len(devices), flush=True)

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

    switched = migrated = False
    with tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage:
        staged = Path(stage) / "data.sqlite3"
        try:
            quiesce()
            check(snapshot("wg") == state, "Hub changed")
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
                    closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
                check(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "Unexpected journal")
                db.backup(copy)
                counts = audit(copy)
                check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0029_panel_events",), "Need migration 0029")
            print("Verified backup", backup, flush=True)
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                pending = db.execute("SELECT public FROM panel_wireguardpeer WHERE deleting").fetchall()
            check(len(pending) <= 1, "Ambiguous pending deletion")
            if pending:
                target_key = pending[0][0]
                allowed = {k: v for k, v in state.items() if k[1] == "allowed-ips" and
                           any(target_key in row for row in v)}
                check(len(allowed) == 1 and len(next(iter(allowed.values()))) == 1, "Ambiguous retiring peer")
                expected = {k: v for k,v in state.items() if k not in allowed}
                try:
                    manage("shell", "-c", FINALIZE, database=DB)
                finally:
                    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                        if not db.execute("SELECT 1 FROM panel_wireguardpeer WHERE public=?", (target_key,)).fetchone():
                            state = expected
                check(snapshot("wg") == expected, "Unexpected key change")
                with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
                        closing(sqlite3.connect(backup / "after-removal.sqlite3")) as copy:
                    db.backup(copy)
                    counts = audit(copy)
                    check(not copy.execute("SELECT 1 FROM panel_wireguardpeer WHERE deleting").fetchone(),
                          "Pending cleanup remains")
                print("Verified deletion and key revocation. Remaining peers:", counts[2][0], flush=True)
            for name, src in changes.items():
                target = app / name
                reference = app / ("staticfiles/panel/app.js" if name.startswith("staticfiles/")
                                   else "panel/migrations/0029_panel_events.py")
                replace(target, src.read_bytes(), target if target.exists() else reference)
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if name.startswith("panel/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            shutil.copyfile(backup / ("after-removal.sqlite3" if pending else "data.sqlite3"), staged)
            staged.chmod(0o600)
            shutil.chown(staged, USER, USER)
            shutil.chown(stage, USER, USER)
            manage("check", database=staged)
            manage("migrate", "--noinput", database=staged)
            manage("migrate", "--check", database=staged)
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected migration effect")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0030_awg_profile_labels",), "Missing labels migration")
            # This migration is state-only. Avoid replacing the live database.
            manage("migrate", "panel", "0030", "--noinput", database=DB)
            migrated = True
            check(snapshot("wg") == state, "Peers changed during staging")
            stop_hub()
            switched = True
            for path in (profile, helper):
                replace(path, (SOURCE / "deploy/wireguard" / path.name).read_bytes(), backup / "hub.py")
            start_hub("awg")
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                check(audit(db)[:9] == counts[:9], "Unexpected live data change")
                check(db.execute("SELECT count(*) FROM panel_wireguardpeer WHERE enabled AND NOT registered")
                      .fetchone() == (0,), "Peer was not registered")
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, NEW_MARK)
            proxy_check()
            run("systemctl", "start", TRAFFIC, ONBOARD)
            time.sleep(3)
            check(all(active(u) for u in [PANEL, TRAFFIC, ONBOARD, PROXY, *units[:2]]), "Worker failed")
            check(snapshot("awg") == state, "Peer verification failed")
            print("Panel and workers verified", flush=True)
            # Old handshakes no longer describe these connections. Preserve the
            # credentials, TLS pins, HTTPS retry budget, leases and ACL state.
            manage("shell", "-c",
                   "from panel.models import Connection; from django.utils import timezone; "
                   "n=Connection.objects.filter(wg_peer__enabled=True,wg_peer__deleting=False,"
                   "wg_peer__handshake__isnull=True).update(status='unknown', checked_at=None,"
                   "wg_setup_started=timezone.now(),wg_retry_at=None,wg_retries=0); "
                   "print('Waiting for AWG import:',n)", database=DB)
            run("systemctl", "start", *timers)
            check(all(active(u) for u in [*units, *timers]), "Timers failed")
        except BaseException:
            if applied:
                quiesce()
                if switched:
                    stop_hub()
                    replace(helper, (backup / "hub.py").read_bytes(), backup / "hub.py")
                    profile.unlink(missing_ok=True)
                if migrated:
                    # Only remove the no-op migration record, never overwrite
                    # user data with an older snapshot after HTTPS has opened.
                    with closing(sqlite3.connect(DB)) as db, db:
                        db.execute("DELETE FROM django_migrations WHERE app='panel' AND name='0030_awg_profile_labels'")
                for name in reversed(applied):
                    target = app / name
                    if (backup / name).exists():
                        replace(target, (backup / name).read_bytes(), backup / name)
                    else:
                        target.unlink(missing_ok=True)
            start_hub("wg")
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
            healthy(host, OLD_MARK)
            proxy_check()
            print("Previous version running", flush=True)
            raise
    print("AmneziaWG migration committed. Reimport one new profile per router.", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    with open("/run/keen-wg-activate.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        main()
