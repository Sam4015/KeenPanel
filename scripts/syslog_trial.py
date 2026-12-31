"""Short, foreground, one-peer Syslog trial for a managed KeenPanel hub."""
import argparse
from contextlib import contextmanager
import fcntl
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import secrets
import signal
import subprocess
import sys

PORT = 5514
TABLE = "inet keen_wg_panel"


def nft(batch):
    subprocess.run(["nft", "-f", "-"], input=batch, text=True, check=True, timeout=8)


@contextmanager
def permit(device, address, hub_ip):
    # The kernel expires the source even if the foreground process is killed.
    tag = "kp_syslog_" + secrets.token_hex(8)
    nft(f"""add set {TABLE} {tag} {{ type ipv4_addr; flags timeout; }}
add element {TABLE} {tag} {{ {address} timeout 12m }}
insert rule {TABLE} input iifname "{device}" ip saddr @{tag} ip daddr {hub_ip} udp dport {PORT} limit rate 25/second burst 50 packets accept comment "{tag}"
""")
    try:
        yield
    finally:
        data = subprocess.check_output(["nft", "-j", "-a", "list", "chain", "inet",
                                        "keen_wg_panel", "input"], timeout=8)
        rules = [item["rule"] for item in json.loads(data)["nftables"] if "rule" in item]
        handles = [int(rule["handle"]) for rule in rules if rule.get("comment") == tag]
        if len(handles) != 1:
            raise RuntimeError("Проверьте временное правило " + tag)
        nft(f"delete rule {TABLE} input handle {handles[0]}\ndelete set {TABLE} {tag}\n")


def trial(maintenance, args):
    hub = maintenance["Hub"]()
    if hub.app != maintenance["SOURCE"] or hub.port <= PORT < hub.port + len(hub.devices):
        raise RuntimeError("Проверьте каталог активной панели и порт Syslog.")
    account = pwd.getpwnam(maintenance["USER"])
    if not account.pw_uid or not account.pw_gid:
        raise RuntimeError("Нужен отдельный пользователь панели.")
    cmd = [hub.app / ".venv/bin/python", "-B", "-u", "manage.py", "interface_syslog",
           "--owner=" + args.owner]
    options = dict(cwd=hub.app, user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                   env=dict(hub.variables, PATH=os.environ["PATH"], LC_ALL="C.UTF-8"))
    if args.list:
        return subprocess.run(cmd + ["--list"], **options, timeout=20).returncode
    cmd.append(f"--client-id={args.client_id}" if args.client_id is not None else "--client=" + args.client)
    # Django already wrote a specific error to stderr. Do not misreport a lookup
    # failure as a firewall problem, or touch nftables before successful selection.
    probe = subprocess.run(cmd, **options, stdout=subprocess.PIPE, timeout=20)
    if probe.returncode:
        return probe.returncode
    ip, token = json.loads(probe.stdout)
    address = IPv4Address(ip)
    net = runpy.run_path(str(maintenance["LIB"] / "hub.py"))["network"](
        hub.variables.get("WG_NETWORK", "10.77.0.0/24"))
    index = int(address) - int(net[2])
    if not 0 <= index < net.num_addresses - 3 or not re.fullmatch("[a-f0-9]{64}", token):
        raise RuntimeError("Неверный адрес или идентификатор клиента.")
    device = hub.devices[index if int(hub.variables.get("WG_LAN_SLOTS", 0)) else 0]
    stopped = False

    def stop(*_):
        nonlocal stopped
        stopped = True

    for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, stop)
    with permit(device, address, net[1]):
        if stopped:
            return 1
        with subprocess.Popen(cmd + ["--identity", token], **options) as child:
            while child.poll() is None:
                if stopped:
                    child.terminate()
                    break
                try:
                    child.wait(timeout=.5)
                except subprocess.TimeoutExpired:
                    pass
            return child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--client")
    target.add_argument("--client-id", type=int)
    target.add_argument("--list", action="store_true")
    args = parser.parse_args()
    if os.getuid() or not sys.flags.isolated:
        raise SystemExit("Используйте sudo /usr/bin/python3 -I")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    maintenance = runpy.run_path(str(Path(__file__).with_name("hub_maintenance.py")))
    # Prevent an upgrade, uninstall or second trial during cleanup.
    with open("/run/keen-wg-activate.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return trial(maintenance, args)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BlockingIOError:
        raise SystemExit("Уже выполняется обслуживание или другая проба.") from None
    except (ValueError, KeyError, IndexError, TypeError, OSError, subprocess.SubprocessError, RuntimeError) as error:
        raise SystemExit(f"Проба не завершена ({type(error).__name__}). Проверьте службы и правила хаба.") from None
