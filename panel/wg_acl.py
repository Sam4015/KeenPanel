"""Small AmneziaWG RCI adapter for application firewall rules.

Commands use validated numeric addresses, generated ACL names and either
the peer interface or a separately verified upstream interface.
"""
import hashlib
import json
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from urllib.request import Request

from .models import WanDeny
from .management.commands.check_status import _interface_records, connection_opener
from .wg_transport import router_endpoint, target
from .wireguard import HubError

LIMIT = 2 * 1024 * 1024
MASK = "255.255.255.255"
ANY = "0.0.0.0"
UPLINK = re.compile(r"(?:PPPoE|PPTP|L2TP|UsbModem|UsbQmi|UsbLte|UsbEthernet|(?:Gigabit|Fast)?Ethernet)\d{1,5}(?:/Vlan\d{1,4})?", re.ASCII)
INVALID = "Не удалось проверить правила и привязки RCI. Изменения остановлены."
CONFLICT = "Правило или привязка изменены. Проверьте список на роутере."


class FirewallError(Exception):
    pass


def rejected(value):
    if isinstance(value, list):
        return any(map(rejected, value))
    if isinstance(value, dict):
        return (bool(value.get("error")) or str(value.get("status", "")).lower() in ("error", "failed")
                or any(map(rejected, value.values())))
    return False


def exact(row, source, destination, port, *, deny=False):
    return (row.get("action") == ("deny" if deny else "permit") and row.get("protocol") == "tcp"
            and row.get("source") == source and row.get("destination") == destination
            and row.get("source-mask") == (ANY if deny else MASK) and row.get("destination-mask") == MASK
            and row.get("dst-port-operator") == "eq" and str(row.get("destination-port")) == str(port)
            and row.get("disable", False) is False
            and not any(row.get(k) for k in ("source-port", "src-port-operator", "source-end-port",
                                            "destination-end-port", "schedule", "time-range")))


def overlaps(row, source, destination, port):
    # Unknown restrictions are treated conservatively. Never override a deny,
    # disabled permission, schedule or narrower source-port filter.
    if row.get("protocol") in ("udp", "icmp", "icmpv6"):
        return False
    try:
        for field, address in (("source", source), ("destination", destination)):
            net = IPv4Network(f"{row[field]}/{row[field + '-mask']}", strict=False)
            if IPv4Address(address) not in net:
                return False
        if row.get("dst-port-operator") == "eq":
            return int(row["destination-port"]) == port
    except (ValueError, KeyError, TypeError):
        pass
    return True


def bindings(config, device):
    # Only retain the binding projection. Never persist or log rc/interface.
    if (not isinstance(config, dict) or not isinstance(config.get(device), dict)
            or "ip" not in config[device]):
        raise FirewallError(INVALID)
    result = {}
    for name, interface in config.items():
        if not isinstance(interface, dict) or not isinstance(interface.get("ip", {}), dict):
            raise FirewallError(INVALID)
        groups = interface.get("ip", {}).get("access-group", [])
        if isinstance(groups, dict):
            groups = [groups]
        if not isinstance(groups, list):
            raise FirewallError(INVALID)
        for group in groups:
            if (not isinstance(group, dict) or group.get("direction") not in ("in", "out")
                    or not isinstance(group.get("acl"), str) or not group["acl"]):
                raise FirewallError(INVALID)
            result.setdefault((name, group["direction"]), []).append(group["acl"])
    return result


@dataclass
class Snapshot:
    rows: list
    groups: dict
    device: str

    def excluding(self, label):
        groups = {key: [v for v in values if v != label] for key, values in self.groups.items()}
        return ([r for r in self.rows if r["acl"] != label], {k: v for k, v in groups.items() if v})

    def manual(self, source, destination, port, label=None):
        incoming = self.groups.get((self.device, "in"), [])
        found = False
        for row in self.rows:
            if row["acl"] == label or row["acl"] not in incoming:
                continue
            if exact(row, source, destination, port):
                found = True
            elif overlaps(row, source, destination, port):
                return "conflict"
        return "manual" if found else None

    def own(self, permit):
        label = permit.label
        deny = isinstance(permit, WanDeny)
        if deny:
            valid = UPLINK.fullmatch(permit.device) and re.fullmatch(r"KPD[0-9A-F]{12}", label)
        else:
            valid = permit.device == self.device and re.fullmatch(r"KPW[0-9A-F]{12}", label)
        if not valid or not 1 <= permit.port <= 65535:
            raise FirewallError("Правило или привязка изменены. Не совпадают интерфейс, метка или порт.")
        rows = [r for r in self.rows if r["acl"].upper() == label]
        links = [(key, v) for key, values in self.groups.items() for v in values if v.upper() == label]
        if not rows and not links:
            return "", False
        if len(rows) != 1 or rows[0]["acl"] != label:
            raise FirewallError("Правило или привязка изменены. Список правил содержит другие записи.")
        if rows[0].get("description") or not exact(
                rows[0], ANY if deny else permit.source, permit.destination, permit.port, deny=deny):
            raise FirewallError(f"Правило или привязка изменены. Проверьте параметры правила TCP {permit.port}.")
        if links and links != [((permit.device, "in"), label)]:
            raise FirewallError(f"Правило или привязка изменены. Проверьте привязку TCP {permit.port} к интерфейсу.")
        digest = hashlib.sha256(json.dumps(rows[0], sort_keys=True).encode()).hexdigest()
        if permit.fingerprint and digest != permit.fingerprint:
            raise FirewallError(f"Правило или привязка изменены. Изменился отпечаток правила TCP {permit.port}.")
        return digest, bool(links)


class RouterRCI:
    """Bounded RCI requests over the peer's configured management channel."""
    def __init__(self, peer, *, purpose, opener=None):
        url = router_endpoint(peer)
        if not url or (url.scheme == "http" and not peer.firewall_http):
            raise FirewallError("Настройте HTTPS RCI или подтвердите HTTP внутри AmneziaWG.")
        self.base = peer.rci.endpoint + "/rci/"
        self.opener = opener or connection_opener(peer.rci, purpose=purpose)
        self.management = (url.hostname, url.port)
        self.peer = peer

    def request(self, path, command=None):
        return self.exchange(path, {"parse": command} if command is not None else None)

    def exchange(self, path, payload=None):
        req = Request(self.base + path)
        if payload is not None:
            req.data = json.dumps(payload).encode()
            req.add_header("Content-Type", "application/json")
        with self.opener.open(req, timeout=6) as response:
            raw = response.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise FirewallError(INVALID)
        data = json.loads(raw)
        if not isinstance(data, (list, dict)) or rejected(data):
            raise FirewallError(INVALID)
        return data


class RouterACL(RouterRCI):
    def __init__(self, peer, *, opener=None):
        super().__init__(peer, opener=opener, purpose=(
            "Отзыв правил при удалении" if peer.deleting else "Сверка правил межсетевого экрана"))
        records = _interface_records(self.request("show/interface"))
        devices = []
        self.addresses = []
        for record in records:
            try:
                address = str(IPv4Interface(str(record.get("address"))).ip)
            except ValueError:
                continue
            self.addresses.append(address)
            if address == peer.ip:
                devices.append(record.get("id") or record.get("interface-name") or record.get("interface_name"))
        if (len(devices) != 1 or not isinstance(devices[0], str)
                or not re.fullmatch(r"Wireguard[0-9]{1,5}", devices[0], re.I | re.ASCII)):
            raise FirewallError("Не найден единственный интерфейс AmneziaWG с VPN IP роутера.")
        self.device = devices[0]
        self.state = self.snapshot()

    def snapshot(self):
        rows = self.request("show/rc/access-list")
        # On KeeneticOS 5.1.10 the empty IPv4 ACL collection can be {}.
        # Only the literal empty object is equivalent to an empty list.
        if rows == {}:
            rows = []
        if not isinstance(rows, list) or not all(
                isinstance(r, dict) and isinstance(r.get("acl"), str) and r["acl"] for r in rows):
            raise FirewallError("Неизвестный формат правил IPv4 в RCI. Изменения остановлены.")
        config = self.request("show/rc/interface")
        groups = bindings(config, self.device)
        self.ip_interfaces = {name for name, iface in config.items() if isinstance(iface.get("ip"), dict)}
        if not rows and groups:
            raise FirewallError("RCI вернул пустой список правил при наличии привязок. Изменения остановлены.")
        if not set(groups.get((self.device, "in"), [])).issubset({r["acl"] for r in rows}):
            raise FirewallError(INVALID)
        return Snapshot(rows, groups, self.device)

    def confirmed(self, destination, port):
        try:
            target(self.peer, "http", port, "" if destination == self.peer.ip else destination,
                   application=(destination, port) != self.management)
        except (ValueError, OSError, HubError):
            return False
        return self.addresses.count(destination) == 1

    def change(self, permit, operation):
        before = self.state
        label = permit.label
        digest, linked = before.own(permit)
        binding = f"interface {permit.device} ip access-group {label} in"
        if operation == "create" and not digest:
            rule = (f"deny tcp {ANY} {ANY}" if isinstance(permit, WanDeny)
                    else f"permit tcp {IPv4Address(permit.source)} {MASK}")
            command = (f"access-list {label} {rule} "
                       f"{IPv4Address(permit.destination)} {MASK} port eq {int(permit.port)}")
        elif operation == "bind" and digest and not linked:
            command = binding
        elif operation == "unbind" and linked:
            command = "no " + binding
        elif operation == "remove" and digest and not linked:
            command = f"no access-list {label}"
        else:
            raise FirewallError(CONFLICT)
        # Even HTTP 200 may contain a nested error. Never retry a write here.
        # A lost reply can also mean the operation was applied.
        try:
            self.request("", command)
        except Exception:
            # Read back before trusting the result, regardless of the transport error.
            self.state = self.snapshot()
            if self.state == before:
                raise FirewallError("Изменение не подтверждено. Проверьте права RCI и правила на роутере.") from None
        else:
            self.state = self.snapshot()
        current, bound = self.state.own(permit)
        if before.excluding(label) != self.state.excluding(label):
            raise FirewallError("Другие правила изменились во время проверки. Проверьте настройки.")
        if (bool(current) != (operation != "remove") or bound != (operation == "bind")
                or (digest and current and digest != current)):
            raise FirewallError("Изменение не подтверждено. Проверьте права RCI и правила на роутере.")
        return current


def retire(api, permit):
    digest, linked = api.state.own(permit)
    if linked:
        api.change(permit, "unbind")
    if digest:
        api.change(permit, "remove")
    # Keep ownership until both rule and binding are verifiably absent.
    permit.delete()


def ensure(api, permit, *, before_bind=None):
    digest, linked = api.state.own(permit)
    if digest and not linked and permit.attached:
        raise FirewallError("Привязка снята вне панели. Проверьте список на роутере.")
    if not digest:
        # A reboot may discard all unsaved state, including the list.
        if permit.attached:
            permit.attached = False
            permit.save(update_fields=["attached"])
        digest = api.change(permit, "create")
    if not permit.fingerprint:
        permit.fingerprint = digest
        permit.save(update_fields=["fingerprint"])
    if not linked:
        if before_bind:
            before_bind()
        api.change(permit, "bind")
    if not permit.attached:
        permit.attached = True
        permit.save(update_fields=["attached"])
