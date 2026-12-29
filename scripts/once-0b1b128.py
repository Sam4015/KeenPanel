"""Read-only verification of the deployed tunnel history, no RCI or peer sync."""
from pathlib import Path
import pwd
import sqlite3
import subprocess
import sys
import time

app = Path(sys.argv[1])
db = Path("/var/lib/keenetic-webpanel/data.sqlite3")
user = "keenetic-webpanel"
source = Path(__file__).resolve().parents[1]
unit = "keen-wg-refresh.service"


def prop(name, field):
    return subprocess.check_output(["systemctl", "show", name, "-p", field, "--value"], text=True).strip()


if (str(app) != prop("keenetic-panel.service", "WorkingDirectory") or app.stat().st_uid != 0
        or not db.is_file() or db.is_symlink() or db.stat().st_uid != pwd.getpwnam(user).pw_uid):
    raise SystemExit("Unexpected panel layout")

for path in ("panel/management/commands/wg_sync.py", "panel/tunnel_history.py"):
    print(path, "matches release:", (app/path).read_bytes() == (source/path).read_bytes())
for name, fields in [("keen-wg-refresh.timer", ["ActiveState", "SubState", "LastTriggerUSec", "NextElapseUSecMonotonic", "TimersMonotonic"]),
                     (unit, ["Result", "ExecMainStatus", "ExecMainStartTimestamp", "ExecMainExitTimestamp"])]:
    for field in fields:
        print(name, field, prop(name, field))
print("Standard command, user, path:", "manage.py wg_sync" in prop(unit, "ExecStart"),
      prop(unit, "User") == user, prop(unit, "WorkingDirectory") == str(app))
journal = subprocess.run(["journalctl", "-u", unit, "--since", "-10min", "-o", "cat", "--no-pager", "-n", "120"],
                         stdout=subprocess.PIPE, text=True, errors="replace").stdout
for pattern in ("OperationalError", "Could not save tunnel observations", "database is locked",
                "Traceback", "no such table", "CommandError", "PermissionError", "ModuleNotFoundError"):
    if pattern in journal:
        print(pattern, journal.count(pattern))

con = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=5)
con.execute("PRAGMA query_only=ON")


def stats():
    return con.execute("""SELECT count(*), count(distinct peer_id), max(stamp),
            count(distinct case when stamp>=? then peer_id end)
            FROM panel_tunnelobservation""", (int(time.time()) - 180,)).fetchone()


print("Peers, enabled, registered, latest check (UTC):", con.execute(
    "SELECT count(*), sum(enabled), sum(registered), max(checked_at) FROM panel_wireguardpeer").fetchone())
print("Snapshots, with hosts, CPU, memory:", con.execute(
    "SELECT count(*), count(hosts), count(cpu), count(memory) FROM panel_networksnapshot").fetchone())
first = stats()
print("Before: samples, peers, stamp, fresh peers:", first, flush=True)
for _ in range(16):
    time.sleep(5)
    last = stats()
    if last[2] != first[2] and last[3]:
        break
print("After: samples, peers, stamp, fresh peers:", last)
print("Peers with new observations:", con.execute(
    "SELECT count(distinct peer_id) FROM panel_tunnelobservation WHERE stamp>?", (first[2] or 0,)).fetchone()[0])
con.close()
