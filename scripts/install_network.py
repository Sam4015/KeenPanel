"""Read-only network planning for the full installer. stdout is a single plan."""
import argparse
import errno
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

SLOTS = 32
BASE = 51871
DEFAULT = ipaddress.IPv4Network("10.77.0.0/24")
LAN = ipaddress.IPv4Address("192.168.1.1")
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
DOCKER = Path("/var/run/docker.sock")
CONFIG_DIR = Path("/etc/amnezia/amneziawg")
RESERVED = {"wg-panel", *(f"kwg-lan-{i}" for i in range(1, SLOTS))}
TCP = {"initial": (80, 443, 8000, 9187), "verify": (8000, 9187), "activate": (9187,), "active": (9187,)}


@dataclass
class Inventory:
    nets: set = field(default_factory=set)
    udp: set = field(default_factory=set)
    tcp: set = field(default_factory=set)
    awg: bool = False
    docker_awg: bool = False

    def add(self, value):
        if value and value != "default":
            net = ipaddress.ip_network(value, strict=False)
            if net.version == 4 and net.prefixlen:
                self.nets.add(net)


def read(*cmd):
    try:
        return subprocess.check_output(cmd, timeout=20, text=True, stderr=subprocess.PIPE).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"Не удалось проверить сеть через {cmd[0]}. Установка остановлена.") from exc


def interfaces(info, prefix=(), active=False):
    links = json.loads(read(*prefix, "ip", "-j", "-d", "link", "show"))
    awg = False
    for link in links:
        name = link["ifname"]
        if not prefix and name in RESERVED and not (active and name == "wg-panel"):
            raise RuntimeError(f"Интерфейс {name} уже существует. Чужие интерфейсы не изменены.")
        if link.get("linkinfo", {}).get("info_kind") == "amneziawg" or re.fullmatch("awg[0-9]+", name):
            awg = True
    for route in json.loads(read(*prefix, "ip", "-j", "-4", "route", "show", "table", "all")):
        if active and route.get("dev") == "wg-panel":
            continue
        info.add(route.get("dst"))
    for link in json.loads(read(*prefix, "ip", "-j", "-4", "addr", "show")):
        if active and link["ifname"] == "wg-panel":
            continue
        for addr in link["addr_info"]:
            info.add(f"{addr['local']}/{addr['prefixlen']}")
    return awg


def saved_interfaces(info):
    # A stopped awg-quick service can reclaim its interface on reboot.
    # Parse only local addresses and ports. Never execute hooks or log lines.
    for path in CONFIG_DIR.glob("*.conf"):
        if not path.is_file() or path.stem in RESERVED:
            raise RuntimeError(f"Конфликт конфигурации {path.name}. Проверьте awg-quick.")
        info.awg = True
        section = False
        with path.open(errors="replace") as stream:
            for line in stream:
                text = line.partition("#")[0].strip()
                if text.startswith("["):
                    section = text.casefold() == "[interface]"
                if not section:
                    continue
                field, _, value = text.partition("=")
                try:
                    if field.strip().casefold() == "address":
                        for address in value.split(","):
                            info.add(address.strip())
                    elif field.strip().casefold() == "listenport":
                        info.udp.add(int(value))
                except ValueError:
                    raise RuntimeError(f"Проверьте Address и ListenPort в {path.name}.") from None


def docker(info):
    # Explicit local socket only. Inspect published ports even when Docker
    # uses DNAT without a listening socket. Never execute container binaries.
    if not DOCKER.exists():
        return
    if not DOCKER.is_socket():
        raise RuntimeError("Проверьте локальный сокет Docker.")
    client = ("docker", "--host", "unix://" + str(DOCKER))
    networks = read(*client, "network", "ls", "-q").split()
    if networks:
        for line in read(*client, "network", "inspect", "--format", "{{json .IPAM.Config}}", *networks).splitlines():
            for subnet in json.loads(line) or []:
                info.add(subnet.get("Subnet"))
    ids = read(*client, "ps", "-aq").split()
    if not ids:
        return
    fmt = ("[{{json .Name}},{{json .Config.Image}},{{.State.Pid}},"
           "{{json .HostConfig.PortBindings}},{{json .NetworkSettings.Ports}}]")
    seen = {Path("/proc/self/ns/net").stat().st_ino}
    for line in read(*client, "container", "inspect", "--format", fmt, *ids).splitlines():
        name, image, pid, requested, published = json.loads(line)
        if re.search(r"amnezia|\bawg", name + " " + image, re.I):
            info.docker_awg = True
        for ports in (requested, published):
            for target, bindings in (ports or {}).items():
                protocol = target.rsplit("/", 1)[-1]
                for binding in bindings or []:
                    value = binding.get("HostPort")
                    if value and protocol in ("udp", "tcp"):
                        (info.udp if protocol == "udp" else info.tcp).add(int(value))
        if pid:
            namespace = Path(f"/proc/{int(pid)}/ns/net")
            inode = namespace.stat().st_ino
            if inode not in seen:
                seen.add(inode)
                if interfaces(info, ("nsenter", "--net=" + str(namespace), "--")):
                    info.docker_awg = True


def available(port, kind):
    for family, address in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
        if family == socket.AF_INET6 and not socket.has_ipv6:
            continue
        try:
            with socket.socket(family, kind) as probe:
                if family == socket.AF_INET6:
                    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                probe.bind((address, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                return False
            if family == socket.AF_INET6 and exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                continue
            raise
    return True


def subnet(nets):
    # Skip a whole covered interval at once, even for large Docker or VPN routes.
    ranges = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets)
    for start, end in [(int(DEFAULT.network_address), int(PRIVATE[0].broadcast_address)),
                       *[(int(n.network_address), int(n.broadcast_address)) for n in PRIVATE]]:
        for lo, hi in ranges:
            if lo > start + 255:
                break
            if hi >= start:
                start = (hi // 256 + 1) * 256
        if start + 255 <= end:
            return ipaddress.IPv4Network((start, 24))
    raise RuntimeError("Не нашлось свободной частной подсети /24.")


def choose(info, fixed=None, active=False):
    if fixed:
        net, base = fixed
        if (net.prefixlen != 24 or not any(net.subnet_of(n) for n in PRIVATE)
                or LAN in net or not 1024 <= base <= 65536 - SLOTS
                or any(net.overlaps(n) for n in info.nets)):
            raise RuntimeError("Сохранённая сеть или порт недоступны. Проверьте конфликты на VPS.")
        ranges = [(base, base)]
    else:
        net = subnet(info.nets | {ipaddress.IPv4Network("192.168.1.0/24")})
        ranges = [(BASE, 65536 - SLOTS), (1024, BASE - 1)]
    for base, limit in ranges:
        while base <= limit:
            for port in range(base, base + SLOTS):
                if port in info.udp or (not (active and port == base) and not available(port, socket.SOCK_DGRAM)):
                    if not fixed:
                        base = port + 1
                    break
            else:
                return net, base
            if fixed:
                break
    if fixed:
        raise RuntimeError(f"Диапазон UDP {base}–{base + SLOTS - 1} уже занят. Параметры хаба сохранены.")
    raise RuntimeError("Не найден свободный диапазон из 32 UDP-портов.")


def plan(stage, fixed=None):
    info = Inventory()
    active = stage == "active"
    info.awg = interfaces(info, active=active)
    if any(LAN in n for n in info.nets):
        raise RuntimeError(f"Маршрут VPS к {LAN} конфликтует с локальной сетью роутера.")
    saved_interfaces(info)
    docker(info)
    if not active and shutil.which("nft") and "table inet keen_wg_panel" in read("nft", "list", "tables").splitlines():
        raise RuntimeError("Таблица keen_wg_panel уже существует.")
    if stage == "initial":
        if info.awg or Path("/sys/module/amneziawg").exists():
            print("На VPS обнаружен AmneziaWG. Хаб KeenPanel будет отдельным.", file=sys.stderr)
        if info.docker_awg:
            print("Обнаружен VPN в Docker. Проверены сети и опубликованные порты.", file=sys.stderr)
    for port in TCP[stage]:
        if port in info.tcp or not available(port, socket.SOCK_STREAM):
            raise RuntimeError(f"TCP-порт {port} занят. KeenPanel не будет останавливать другие службы.")
    return choose(info, fixed, active)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=TCP)
    parser.add_argument("--network", type=ipaddress.IPv4Network)
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    if (args.network is None) != (args.port is None) or (args.stage != "initial" and not args.network):
        parser.error("Укажите сохранённые сеть и порт.")
    try:
        print(*plan(args.stage, (args.network, args.port) if args.network else None))
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Проверка сети остановлена. {error}")
