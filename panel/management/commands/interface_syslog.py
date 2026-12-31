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

from panel.interface_events import inventory, observe
from panel.models import WireGuardPeer
from panel.wg_acl import RouterRCI
from panel.wg_onboarding import LoginBusy, login_lock
from panel.wireguard import network, slot

PORT = 5514
DURATION = 600

# KeeneticOS CLI reference, "interface ... up/down". Accept only a complete
# interface message, never infer an outage from an arbitrary line or silence.
MESSAGE = re.compile(
    r'(?:<[0-9]{1,3}>)?(?:[ -~]{0,180}?\bndm(?:\[[0-9]+\])?:\s+)?'
    r'Network::Interface::(?:Base|Link):\s+"([^"\r\n]{1,120})":\s+'
    r'(?:interface|link) is (up|down)\.?', re.I | re.ASCII)


def parse(packet):
    if not packet or len(packet) > 1024:
        return None
    try:
        text = packet.rstrip(b"\r\n\0").decode()
    except UnicodeError:
        return None
    if not text.isprintable():
        return None
    match = MESSAGE.fullmatch(text)
    if not match:
        return None
    return match[1].casefold(), "online" if match[2].lower() == "up" else "offline"


def identity(peer):
    return hashlib.sha256(f"{peer.pk}:{peer.router_id}:{peer.public}:{peer.ip}".encode()).hexdigest()


def selected(owner, client):
    try:
        peer = (WireGuardPeer.objects.select_related("router__wireguardlease", "rci")
                .get(router__owner__username=owner, router__name=client, enabled=True, registered=True,
                     deleting=False, router__wireguardlease__released_at=None,
                     router__wireguardlease__isnull=False, rci__isnull=False))
    except (WireGuardPeer.DoesNotExist, WireGuardPeer.MultipleObjectsReturned):
        raise CommandError("Нужен один клиент с указанным именем, туннелем и настроенным RCI.") from None
    if peer.tunnel[0] != "online" or peer.rci.router_id != peer.router_id or not peer.rci.interfaces_at:
        raise CommandError("Нужны активный туннель и хотя бы одна успешная проверка интерфейсов.")
    slot(peer.ip)
    return peer


def current(peer):
    return WireGuardPeer.objects.filter(
        pk=peer.pk, public=peer.public, router_id=peer.router_id, enabled=True,
        deleting=False, registered=True, router__wireguardlease__ip=peer.ip,
        router__wireguardlease__released_at=None, rci__pk=peer.rci.pk, rci__router_id=peer.router_id,
        rci__endpoint=peer.rci.endpoint, router__owner_id=peer.router.owner_id).exists()


@transaction.atomic
def _accept(peer, change, at):
    if not current(peer):
        raise CommandError("Профиль клиента изменился. Приём остановлен.")
    connection = peer.rci
    connection.refresh_from_db(fields=["interfaces_data", "interfaces_at"])
    key, status = change
    rows = connection.interfaces_data
    known = inventory(rows)
    # Some releases emit the interface alias in place of its RCI ID.
    if key not in known:
        aliases = [str(row.get("rci_id") or "").casefold() for row in rows
                   if isinstance(row, dict) and str(row.get("name") or "").casefold() == key]
        if len(aliases) != 1 or aliases[0] not in known:
            return 0
        key = aliases[0]
    return observe(connection, {key: (known[key][0], status)}, at,
                   previous=(connection.interfaces_at, rows), source="syslog")


def accept(peer, change, at):
    for attempt in range(4):
        try:
            return _accept(peer, change, at)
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
    end = time.monotonic() + seconds
    packets = events = 0
    sock.settimeout(1)
    while not stopping() and time.monotonic() < end:
        try:
            packet, (ip, _) = sock.recvfrom(1025)
        except socket.timeout:
            continue
        if ip != peer.ip:
            continue
        packets += 1
        if packets == 1:
            report("Получено первое сообщение через AmneziaWG.")
        change = parse(packet)
        if change and accept(peer, change, timezone.now()):
            events += 1
            report("Изменение записано в «События».")
    return packets, events


class Command(BaseCommand):
    help = "Временная проверка Syslog через один туннель. Запуск из scripts/syslog_trial.py."

    def add_arguments(self, parser):
        parser.add_argument("--owner", required=True)
        parser.add_argument("--client", required=True)
        parser.add_argument("--identity")

    def handle(self, *args, **options):
        peer = selected(options["owner"], options["client"])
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
                    packets, events = receive(sock, peer, DURATION, lambda: stopped, self.stdout.write)
        except CommandError:
            raise
        except Exception as error:
            raise CommandError(f"Проба Syslog остановлена ({type(error).__name__}).") from None
        self.stdout.write(f"Проба завершена. Пакетов {packets}, изменений {events}. Отправка отключена.")
