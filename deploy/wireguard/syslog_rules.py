"""Install only the VPN input exceptions used by the unprivileged receiver."""
import json
from pathlib import Path
import runpy
import subprocess
import sys

CHAIN = "inet keen_wg_panel input"
TAG = "keenpanel-syslog-v1"
PORT = 5514


def rules(hub, layout):
    subnet, port, slots, lan = layout
    net = hub["network"](subnet)
    devices = hub["layout"](net, port, slots, lan)
    if port <= PORT < port + len(devices):
        # Do not expose a hub transport socket as Syslog.
        return []
    result = []
    for index, name in enumerate(devices):
        source = net[index + 2] if slots else net
        result.append(f'insert rule {CHAIN} iifname "{name}" ip saddr {source} ip daddr {net[1]} '
                      f'udp dport {PORT} limit rate 50/second burst 100 packets accept comment "{TAG}"')
    return result


def apply(operation):
    # No web application code, peer input or database access in this process.
    hub = runpy.run_path(str(Path(__file__).with_name("hub.py")))
    run = hub["run"]
    entries = json.loads(run("nft", "-j", "-a", "list", "chain", *CHAIN.split()))
    batch = []
    for item in entries["nftables"]:
        rule = item.get("rule", {})
        if rule.get("comment") == TAG:
            batch.append(f'delete rule {CHAIN} handle {int(rule["handle"])}')
    if operation == "start":
        batch.extend(rules(hub, json.loads(Path("/run/keen-wg/layout").read_text())))
    if batch:
        run("nft", "-f", "-", data="\n".join(batch) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] not in (["start"], ["stop"]):
        raise SystemExit(2)
    try:
        apply(sys.argv[1])
    except subprocess.CalledProcessError:
        raise SystemExit("Ошибка настройки входящего Syslog из туннелей.")
