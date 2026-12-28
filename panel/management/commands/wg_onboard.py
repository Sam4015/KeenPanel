"""Short-lived fast polling for newly issued profiles, shared across browser tabs."""
import logging
from datetime import timedelta
from time import sleep

from django.core.management.base import BaseCommand
from django.db.models import Q
from django.utils import timezone

from panel.models import Connection
from panel.wireguard import HubError, synchronize
from .check_status import refresh_connection

logger = logging.getLogger(__name__)


def tick():
    now = timezone.now()
    profiles = Connection.objects.filter(
        wg_setup_started__isnull=False, wg_peer__enabled=True, wg_peer__registered=True,
        wg_peer__deleting=False,
    ).filter(Q(checked_at__isnull=True) | Q(wg_retry_at__lte=now))
    # One shared hub snapshot while importing. Older imports use the ordinary
    # 45-second snapshot but still trigger a check as soon as it arrives.
    if profiles.filter(wg_peer__handshake__isnull=True, wg_setup_started__gt=now-timedelta(minutes=5),
                       wg_peer__checked_at__lte=now-timedelta(seconds=3)).exists():
        synchronize()
    for c in profiles.filter(wg_peer__handshake__isnull=False).select_related(
            "wg_peer__router__wireguardlease").order_by("wg_setup_started"):
        if c.wg_peer.tunnel[0] != "online":
            continue
        try:
            refresh_connection(c, scheduled=True)
            if not c.wg_setup_started and c.wg_peer.firewall_enabled and c.wg_peer.apps.exists():
                # A completed login has just reconciled the app rules.
                # Apps with independent access may work even if RCI failed.
                from panel.wg_health import enqueue_checks
                enqueue_checks(c.wg_peer_id)
        except Exception as error:
            logger.warning("Initial check %s failed (%s)", c.pk, type(error).__name__)
            # Do not keep attempting a login every second after an
            # unexpected exception, or overwrite a concurrent manual change.
            Connection.objects.filter(
                pk=c.pk, wg_setup_started=c.wg_setup_started, wg_setup_started__isnull=False,
                wg_peer__public=c.wg_peer.public, wg_peer__deleting=False,
                checked_at=c.checked_at, password=c.password, endpoint=c.endpoint,
            ).update(status="offline", diagnostic_message="Не удалось завершить проверку. Повторите вручную.",
                     checked_at=timezone.now(), wg_setup_started=None, wg_retry_at=None, wg_retries=0, wg_ssh_once="")


def resume_rejoins():
    """One explicit upgrade pass for recent, stalled SNI enrollments only."""
    from panel.wg_rejoin import recall
    from panel.wg_transport import SNI_MESSAGES, auto_endpoint

    waiting = Connection.objects.filter(
        wg_setup_started__isnull=True, wg_retry_at__isnull=True, wg_tls_pin="pending",
        status="offline", diagnostic_message__in=SNI_MESSAGES, checked_at__gte=timezone.now()-timedelta(days=1),
        auth_method="digest", password__startswith="fernet$", wg_peer__deleting=False,
        wg_peer__enabled=True, wg_peer__registered=True, wg_peer__handshake__isnull=False,
    ).select_related("router", "wg_peer__router__wireguardlease")
    resumed = 0
    for c in waiting:
        if c.endpoint != auto_endpoint(c.wg_peer):
            continue
        # A restart can leave an old hub snapshot. Queue the profile now,
        # but tick() still requires a fresh handshake before any connection.
        if not recall(c):
            continue
        # Only queue a first login. The regular worker owns the lock, checks
        # the current profile again and runs the normal retry policy.
        resumed += Connection.objects.filter(
            pk=c.pk, wg_peer=c.wg_peer, wg_peer__public=c.wg_peer.public,
            status="offline", checked_at=c.checked_at, diagnostic_message=c.diagnostic_message,
            wg_setup_started__isnull=True, wg_tls_pin="pending", password=c.password,
            wg_peer__deleting=False, wg_peer__enabled=True, endpoint=c.endpoint,
        ).update(wg_setup_started=timezone.now(), wg_retry_at=timezone.now(), wg_retries=0)
    return resumed


class Command(BaseCommand):
    help = "Check newly joined AmneziaWG clients even when the card is closed."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")
        parser.add_argument("--resume-rejoins", action="store_true",
                            help="Queue recent stalled SNI profiles with an unambiguous TLS identity and exit")

    def handle(self, *args, **options):
        if options.get("resume_rejoins"):
            self.stdout.write(f"Queued first RCI checks: {resume_rejoins()}")
            return
        while True:
            try:
                tick()
            except HubError:
                if options["once"]:
                    raise
                logger.warning("AmneziaWG hub temporarily unavailable")
                sleep(10)
            if options["once"]:
                return
            sleep(1)
