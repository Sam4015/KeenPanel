"""Receive interface transitions on the hub address, never store the journal."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import logging
import selectors
import signal
import socket
import time

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections, DatabaseError
from django.utils import timezone

from panel.models import WireGuardPeer
from panel.syslog_monitor import device, peers, reconcile
from panel.wireguard import HubError, network
from .interface_syslog import PORT, accept, parse

logger = logging.getLogger(__name__)


def refresh(selector, sockets):
    sources = {}
    collision = settings.WG_PORT <= PORT < settings.WG_PORT + max(1, settings.WG_LAN_SLOTS)
    enabled = peers().filter(router__owner__syslog_enabled=True, rci__interfaces_at__isnull=False).exclude(
        rci__wg_tls_pin="pending").only("public", "syslog_received_at", "router__owner__id",
                                         "router__wireguardlease__ip", "rci__router_id", "rci__endpoint")
    for peer in (() if collision else enabled):
        if peer.rci.router_id != peer.router_id:
            continue
        try:
            sources[device(peer.ip), peer.ip] = peer
        except HubError:
            continue
    devices = {dev for dev, _ in sources}
    for dev in sockets.keys() - devices:
        sock = sockets.pop(dev)
        selector.unregister(sock)
        sock.close()
    for dev in devices - sockets.keys():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
            sock.bind((str(network()[1]), PORT))
            sock.setblocking(False)
            selector.register(sock, selectors.EVENT_READ, dev)
            sockets[dev] = sock
        except OSError:
            sock.close()
    return {key: peer for key, peer in sources.items() if key[0] in sockets}


def process(sources, dev, ip, packet):
    peer = sources.get((dev, ip))
    if not peer:
        return
    now = timezone.now()
    # Coarsen the last receipt timestamp to avoid a database write per packet.
    if not peer.syslog_received_at or peer.syslog_received_at < now - timedelta(minutes=5):
        WireGuardPeer.objects.filter(pk=peer.pk, public=peer.public, router__owner__syslog_enabled=True,
                                     deleting=False, enabled=True).update(syslog_received_at=now)
        peer.syslog_received_at = now
    change = parse(packet)
    if change:
        accept(peer, change, now, continuous=True)


def sync(bound, stopping):
    close_old_connections()
    try:
        reconcile(bound, stopping)
    finally:
        close_old_connections()


class Command(BaseCommand):
    help = "Приём Syslog по AmneziaWG для учётных записей с включённым мониторингом."

    def handle(self, *args, **options):
        stopping = False

        def stop(*_):
            nonlocal stopping
            stopping = True

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        sockets = {}
        task = None
        next_refresh = 0
        # A slow RCI login must not block other routers' incoming datagrams.
        with ThreadPoolExecutor(max_workers=1) as pool, selectors.DefaultSelector() as selector:
            try:
                while not stopping:
                    if time.monotonic() >= next_refresh:
                        close_old_connections()
                        sources = refresh(selector, sockets)
                        next_refresh = time.monotonic() + 5
                        if task is None or task.done():
                            if task and task.exception():
                                logger.warning("Syslog configuration cycle failed")
                            task = pool.submit(sync, frozenset(sources), lambda: stopping)
                    for key, _ in selector.select(1):
                        try:
                            data, (ip, _) = key.fileobj.recvfrom(1025)
                            process(sources, key.data, ip, data)
                        except (CommandError, BlockingIOError):
                            continue
                        except DatabaseError:
                            logger.warning("Syslog storage temporarily unavailable")
            finally:
                for sock in sockets.values():
                    sock.close()
