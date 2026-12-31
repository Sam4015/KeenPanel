"""One foreground Syslog trial. Never persist or print a received packet."""
from contextlib import contextmanager
import hashlib
import json
import re
import signal
import socket
import time

from django.core.management.base import BaseCommand, CommandError
from django.db import OperationalError, transaction
from django.utils import timezone

from panel.interface_events import inventory, observe, resolve
from panel.management.commands.check_status import normalize_interfaces
from panel.models import Connection, Router, User, WireGuardPeer
from panel.wg_acl import RouterRCI
from panel.wg_onboarding import LoginBusy, login_lock
from panel.wireguard import HubError, network, slot

PORT = 5514
DURATION = 600

# KeeneticOS CLI reference, "interface ... up/down". Accept only a complete
# interface message, never infer an outage from an arbitrary line or silence.
MESSAGE = re.compile(
    r'(?:<[0-9]{1,3}>)?(?:[^\r\n]{0,180}?\bndm(?:\[[0-9]+\])?:\s+)?'
    r'Network::Interface::(?:Base|Link|Wireguard|Ppp|Ethernet|OpkgTun|Proxy):\s+'
    r'"(?P<name>[^"\r\n]{1,160})":\s+'
    r'(?:(?:interface|link) (?:is )?(?P<state>up|down)'
    r'|"[a-z0-9-]{1,40}" changed "link" layer state "(?P<old>running|pending|disabled)" '
    r'to "(?P<new>running|pending|disabled)")\.?', re.I | re.ASCII)


def parse(packet):
    if not packet or len(packet) > 1024:
        return None
    try:
        text = packet.rstrip(b" \t\r\n\0").decode().replace("\t", " ").lstrip(" ")
    except UnicodeError:
        return None
    if not text.isprintable():
        return None
    match = MESSAGE.fullmatch(text)
    if not match:
        return None
    if match["state"]:
        online = match["state"].lower() == "up"
    else:
        # Only the link layer determines connectivity here. IPv4, IPv6 and
        # configuration state messages can accompany a single link change.
        online = match["new"].lower() == "running"
        if online == (match["old"].lower() == "running"):
            return None
    return match["name"].strip().casefold(), "online" if online else "offline"


def identity(peer):
    return hashlib.sha256(f"{peer.pk}:{peer.router_id}:{peer.public}:{peer.ip}".encode()).hexdigest()


def clients(owner):
    try:
        user = User.objects.only("pk").get(username=owner)
    except User.DoesNotExist:
        raise CommandError("Учётная запись панели не найдена. Проверьте --owner.") from None
    return Router.objects.filter(owner=user).select_related("wireguardlease", "wg__rci")


def selected(owner, client=None, client_id=None):
    routers = clients(owner)
    if client_id is not None and not 0 < client_id < 2**63:
        raise CommandError("Укажите положительный номер клиента из --list.")
    # Resolve the router before checking readiness. Never select one of several
    # namesakes just because its tunnel is currently the only active one.
    try:
        router = routers.get(pk=client_id) if client_id is not None else routers.get(name=client)
    except Router.DoesNotExist:
        raise CommandError("Клиент не найден у этой учётной записи. Проверьте текущее имя и номер через --list.") from None
    except Router.MultipleObjectsReturned:
        raise CommandError("Несколько клиентов с таким именем. Посмотрите --list и укажите --client-id.") from None
    peer = getattr(router, "wg", None)
    if not peer:
        raise CommandError("Для клиента не настроен туннель AmneziaWG.")
    if peer.deleting:
        raise CommandError("Идёт удаление туннеля клиента.")
    if not peer.enabled:
        raise CommandError("Туннель клиента отключён.")
    if not peer.registered:
        raise CommandError("Клиент не зарегистрирован на хабе AmneziaWG.")
    lease = getattr(router, "wireguardlease", None)
    if not lease or lease.released_at:
        raise CommandError("У клиента нет действующего VPN-адреса.")
    if not getattr(peer, "rci", None) or peer.rci.router_id != router.pk:
        raise CommandError("Не настроен доступ RCI через AmneziaWG для этого клиента.")
    if peer.tunnel[0] != "online":
        raise CommandError(f"Туннель AmneziaWG недоступен. {peer.state}. Проверьте туннель в карточке клиента.")
    if not peer.rci.interfaces_at:
        raise CommandError("Нет данных интерфейсов. Нажмите «Проверить сейчас» в карточке клиента.")
    try:
        slot(peer.ip)
    except HubError as error:
        raise CommandError(str(error)) from None
    return peer


def current(peer, *, continuous=False):
    return WireGuardPeer.objects.filter(
        pk=peer.pk, public=peer.public, router_id=peer.router_id, enabled=True,
        deleting=False, registered=True, router__wireguardlease__ip=peer.ip,
        router__wireguardlease__released_at=None, rci__pk=peer.rci.pk, rci__router_id=peer.router_id,
        rci__endpoint=peer.rci.endpoint, router__owner_id=peer.router.owner_id,
        **({"router__owner__syslog_enabled": True} if continuous else {})).exists()


@transaction.atomic
def _accept(peer, change, at, continuous):
    if not current(peer, continuous=continuous):
        raise CommandError("Профиль клиента изменился. Приём остановлен.")
    connection = peer.rci
    connection.refresh_from_db(fields=["interfaces_data", "interfaces_at"])
    key, status = change
    rows = connection.interfaces_data
    known = inventory(rows)
    key = resolve(rows, key)
    if key not in known:
        return None
    return observe(connection, {key: (known[key][0], status)}, at,
                   previous=(connection.interfaces_at, rows), source="syslog")


def accept(peer, change, at, *, continuous=False):
    for attempt in range(4):
        try:
            return _accept(peer, change, at, continuous)
        except OperationalError as error:
            if "locked" not in str(error).lower() or attempt == 3:
                raise
            time.sleep(.05 * (attempt + 1))


def servers(api):
    system = api.request("show/rc/system")
    if not isinstance(system, dict) or not system or not isinstance(system.get("log", {}), dict):
        raise CommandError("RCI не подтвердил текущие настройки журнала.")
    return system.get("log", {}).get("server")


def confirmed(config, target):
    if isinstance(config, list) and len(config) == 1:
        config = config[0]
    if isinstance(config, dict):
        host, port = target.split(":")
        return (list(config) == [target] or str(config.get(host)) == port
                or (config.get("address") == host and str(config.get("port")) == port)
                or config.get("address") == target)
    return config == target


def remove_sender(peer, command):
    for attempt in range(16):
        try:
            with login_lock(peer.pk):
                if not current(peer):
                    raise RuntimeError
                cleanup = RouterRCI(peer, purpose="Завершение пробы Syslog")
                cleanup.request("", "no " + command)
                if servers(cleanup) not in (None, [], {}):
                    raise RuntimeError
                return
        except LoginBusy:
            if attempt == 15:
                raise
            time.sleep(1)


def baseline(peer, api):
    # A scheduled sample may predate a rename or a reconnect by several hours.
    # Take one fresh reading in the setup session, never poll on a timer.
    at = timezone.now()
    rows = normalize_interfaces(api.request("show/interface"))
    changes = inventory(rows)
    if not changes:
        raise CommandError("RCI не вернул отслеживаемых интерфейсов. Пересылка не включена.")
    connection = peer.rci
    with transaction.atomic():
        updated = Connection.objects.filter(
            pk=connection.pk, wg_peer=peer, router_id=peer.router_id,
            interfaces_at=connection.interfaces_at, endpoint=connection.endpoint,
        ).update(interfaces_at=at, interfaces_data=rows)
        if not updated or not current(peer):
            raise CommandError("Данные клиента изменились. Повторите запуск.")
        observe(connection, changes, at, previous=(connection.interfaces_at, connection.interfaces_data), source="rci")
    connection.interfaces_at, connection.interfaces_data = at, rows


@contextmanager
def temporary_sender(peer):
    # No 'configuration save': do not persist a trial or unrelated pending edits.
    target = f"{network()[1]}:{PORT}"
    command = "system log server " + target
    armed = False
    try:
        with login_lock(peer.pk):
            if not current(peer):
                raise CommandError("Профиль изменился до начала пробы.")
            api = RouterRCI(peer, purpose="Проба Syslog")
            if servers(api) not in (None, [], {}):
                raise CommandError("На роутере уже настроен Syslog. Настройки не изменены.")
            baseline(peer, api)
            armed = True
            api.request("", command)
            if not confirmed(servers(api), target):
                raise CommandError("Роутер не подтвердил адрес Syslog.")
        yield
    finally:
        if armed:
            try:
                remove_sender(peer, command)
            except Exception:
                raise CommandError(f"Проверьте отключение Syslog на роутере. Команда CLI: no {command}") from None


def receive(sock, peer, seconds, stopping, report):
    start = time.monotonic()
    next_report = start + 30
    packets = candidates = parsed = matched = events = 0

    def summary():
        return (f"Пакетов {packets}, об интерфейсах {candidates}, распознано состояний {parsed}, "
                f"сопоставлено {matched}, изменений {events}.")

    sock.settimeout(1)
    while not stopping() and (now := time.monotonic()) < start + seconds:
        if now >= next_report:
            report(summary())
            next_report = now + 30
        try:
            packet, (ip, _) = sock.recvfrom(1025)
        except socket.timeout:
            continue
        if ip != peer.ip:
            continue
        packets += 1
        if packets == 1:
            report("Получено первое сообщение через AmneziaWG.")
        if b"network::interface::" in packet.lower():
            candidates += 1
        change = parse(packet)
        if not change:
            continue
        parsed += 1
        count = accept(peer, change, timezone.now())
        if count is None:
            continue
        matched += 1
        if count:
            events += count
            report("Изменение записано в «События».")
    if packets:
        report(summary())
    return packets, events


class Command(BaseCommand):
    help = "Временная проверка Syslog через один туннель. Запуск из scripts/syslog_trial.py."

    def add_arguments(self, parser):
        parser.add_argument("--owner", required=True)
        target = parser.add_mutually_exclusive_group(required=True)
        target.add_argument("--client")
        target.add_argument("--client-id", type=int)
        target.add_argument("--list", action="store_true")
        parser.add_argument("--identity")

    def handle(self, *args, **options):
        if options["list"]:
            rows = clients(options["owner"]).order_by("pk").values_list("pk", "name", "wireguardlease__ip")
            if not rows:
                self.stdout.write("У этой учётной записи нет клиентов.")
            for pk, name, ip in rows:
                self.stdout.write(f"ID {pk} · {name!r} · {ip or 'без VPN-адреса'}")
            return
        peer = selected(options["owner"], options["client"], options["client_id"])
        if peer.router.owner.syslog_enabled or peer.syslog_target:
            raise CommandError("Постоянный мониторинг включён или ещё отключается. Проверьте раздел «Настройки».")
        if not options["identity"]:
            self.stdout.write(json.dumps([peer.ip, identity(peer)]))
            return
        if identity(peer) != options["identity"]:
            raise CommandError("После выбора изменился клиент или туннель.")
        index = slot(peer.ip)
        device = f"kwg-lan-{index}" if index else "wg-panel"
        stopped = False

        def stop(*_):
            nonlocal stopped
            stopped = True

        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, stop)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
                sock.bind((str(network()[1]), PORT))
                with temporary_sender(peer):
                    self.stdout.write("Приём Syslog на 10 минут. Для завершения нажмите Ctrl+C.")
                    self.stdout.write("Не сохраняйте настройки роутера во время пробы. "
                                      "Веб-интерфейс может сохранять их автоматически.")
                    packets, events = receive(sock, peer, DURATION, lambda: stopped, self.stdout.write)
        except CommandError:
            raise
        except Exception as error:
            raise CommandError(f"Проба Syslog остановлена ({type(error).__name__}).") from None
        self.stdout.write(f"Проба завершена. Пакетов {packets}, изменений {events}. Отправка отключена.")
