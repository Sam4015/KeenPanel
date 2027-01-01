"""One independent sampler for all dashboard tabs, never a full router check."""
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from time import monotonic, sleep, time
from urllib.error import HTTPError

from django.core.management.base import BaseCommand
from django.db import connections

from panel import firmware
from panel.models import Connection, TrafficFrame, TrafficPeriod, TrafficWatch
from panel.traffic_periods import RETENTION
from panel.network_summary import expire_snapshots
from panel.traffic import IDLE, LIVE, available, identity, record, sample
from .check_status import connection_opener

logger = logging.getLogger(__name__)


@dataclass(repr=False)
class Session:
    profile: tuple = ()
    opener: object = None
    blocked_until: float = 0
    previous_error: str = ""


def profile(pk):
    return Connection.objects.select_related("wg_peer__router__wireguardlease").filter(pk=pk).first()


def collect(pk, session):
    c = profile(pk)
    if not c or not available(c):
        session.opener = None
        return
    signature = identity(c)
    if signature != session.profile:
        session.profile = signature
        session.opener = None
        session.blocked_until = 0
        session.previous_error = ""
    if monotonic() < session.blocked_until:
        return
    reused = session.opener is not None
    try:
        if not reused:
            purpose = "Сбор трафика" + (f" · повторный вход после {session.previous_error}"
                                       if session.previous_error else " · новый сеанс")
            session.opener = connection_opener(c, purpose=purpose)
            session.previous_error = ""
        values = sample(c, session.opener)
    except HTTPError as exc:
        session.previous_error = f"HTTP {exc.code}"
        session.opener = None
        if exc.code in (401, 403) and not reused:
            session.blocked_until = monotonic() + 180 * 60
        elif exc.code == 429:
            session.blocked_until = monotonic() + IDLE
        elif not (reused and exc.code == 401):
            session.blocked_until = monotonic() + 30
        exc.close()
        return
    except Exception:
        session.previous_error = "сбоя опроса"
        session.opener = None
        session.blocked_until = monotonic() + 30
        raise
    # A connection or its peer may have changed during network I/O.
    current = profile(pk)
    if current and available(current) and identity(current) == signature:
        record(c, values, int(time()))
        if not values:
            session.blocked_until = monotonic() + IDLE


def background(pk, session):
    try:
        collect(pk, session)
    except Exception as error:
        # Never log credentials, RCI payloads or router addresses.
        logger.warning("Traffic sample failed for connection %s (%s)", pk, type(error).__name__)
    finally:
        connections.close_all()


class Command(BaseCommand):
    help = "Collect live counters only while a graph is open."

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="Run one live sampling cycle and exit")

    def handle(self, *args, **options):
        sessions, started, pending = {}, {}, {}
        next_sweep = next_firmware = next_daily = 0
        firmware_job = None
        # Reserve one slot for KeeneticOS. Catalog polling must not delay live charts.
        with ThreadPoolExecutor(max_workers=7, thread_name_prefix="traffic") as pool:
            while True:
                now, clock = int(time()), monotonic()
                if (not options["once"] and clock >= next_firmware
                        and (firmware_job is None or firmware_job.done())):
                    if clock >= next_daily:
                        daily = firmware.daily_checks()
                        next_daily = clock + 900
                    firmware_job = pool.submit(firmware.tick, daily)
                    next_firmware = clock + 2
                watching = set(TrafficWatch.objects.filter(until__gt=now).values_list("pk", flat=True))
                if clock >= next_sweep:
                    expire_snapshots(now)
                    TrafficFrame.objects.filter(expires__lte=now).delete()
                    TrafficPeriod.objects.filter(updated__lt=now - RETENTION).delete()
                    TrafficWatch.objects.filter(until__lte=now).delete()
                    for pk in sessions.keys() - watching:
                        sessions.pop(pk)
                        started.pop(pk, None)
                    next_sweep = clock + 30
                pending = {pk: job for pk, job in pending.items() if not job.done()}
                for pk in sorted(watching, key=lambda n: started.get(n, 0)):
                    if pk in pending or (pk in started and clock - started[pk] < LIVE):
                        continue
                    if not options["once"] and len(pending) >= 6:
                        break
                    session = sessions.setdefault(pk, Session())
                    pending[pk] = pool.submit(background, pk, session)
                    started[pk] = clock
                if options["once"]:
                    return
                sleep(1)
