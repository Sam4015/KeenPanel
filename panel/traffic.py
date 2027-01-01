"""Read-only traffic samples. The browser never supplies an RCI command or destination."""
import json
import logging
import re
from time import time
from urllib.parse import urlsplit
from urllib.request import Request

from django.db import IntegrityError, transaction
from django.http import HttpResponseBadRequest, JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from .models import Connection, TrafficFrame, TrafficWatch
from .traffic_periods import crosses_boundary, summaries, update_periods
from .wg_transport import valid_endpoint

DAY = 86400
LIVE = 5
IDLE = 300
# Bucket size in seconds. Five-second history is deliberately short-lived.
PERIODS = {300: 5, 3600: 300, DAY: 1800, 7 * DAY: 10800, 30 * DAY: 43200}
LIMIT = 1024 * 1024


def interface_map(c):
    return {f"{item.get('type') or 'Другие'}::{item['name']}": item
            for item in c.interface_items if item.get("name")}


def identity(c):
    peer = c.wg_peer
    return (c.pk, c.router_id, c.wg_peer_id, c.endpoint, c.username, c.password, c.auth_method, c.wg_tls_pin,
            peer.ip if peer else None, peer.public if peer else None)


def scheduled_sample(c, opener):
    """Reuse the successful status check. Never initiate or retry a login here."""
    try:
        if not available(c):
            return
        from .network_summary import read_hosts, save_snapshot
        values, host_reply = _sample(c, opener, scheduled=True)
        current = Connection.objects.select_related("wg_peer__router__wireguardlease").filter(pk=c.pk).first()
        if current and available(current) and identity(current) == identity(c):
            now = int(time())
            record(current, values, now)
            save_snapshot(current, now, read_hosts(host_reply, current.interface_items))
    except Exception as exc:
        logging.getLogger(__name__).warning("Scheduled sample failed for %s (%s)", c.pk, type(exc).__name__)


def available(c):
    if (c.status != Connection.Status.ONLINE or not c.interfaces_data
            or c.wg_tls_pin == "pending" or not valid_endpoint(c, urlsplit(c.endpoint))):
        return False
    if c.wg_peer_id:
        peer = c.wg_peer
        return not peer.deleting and peer.tunnel[0] == "online"
    return True


def counters(row):
    """Reject missing, rounded, negative and error values. Zero is a measurement."""
    if not isinstance(row, dict):
        return
    for field in ("show", "interface", "stat"):
        if isinstance(row.get(field), dict):
            row = row[field]
    return byte_pair(row)


def byte_pair(row):
    # A hotspot host has its own byte totals alongside an interface descriptor.
    result = []
    for key in ("rx", "tx"):
        n = row.get(key + "bytes", row.get(key + "-bytes"))
        if not re.fullmatch(r"[0-9]{1,20}", str(n)) or int(n) >= 1 << 64:
            return
        result.append(int(n))
    return result


def exchange(opener, request):
    with opener.open(request, timeout=4) as response:
        payload = response.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("Oversized RCI response")
    return json.loads(payload)


def sample(c, opener):
    return _sample(c, opener, scheduled=False)[0]


def _sample(c, opener, *, scheduled):
    """Batch read-only show interface <id> stat, keeping the router's request order."""
    base = c.endpoint.rstrip("/") + "/rci/"
    ids = {key: item.get("rci_id") or item["name"] for key, item in interface_map(c).items()}
    targets = [(key, name) for key, name in ids.items()
               if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,119}", name)]
    # Keep optional commands last. A router omitting unsupported trailing
    # responses can still supply the original interface counters.
    commands = [{"show": {"interface": {"name": name, "stat": {}}}} for _, name in targets]
    if scheduled:
        commands.extend([{"show": {"ip": {"hotspot": {}}}}, {"show": {"associations": {}}}])
    result, extra = {}, []
    for start in range(0, len(commands), 64):
        group = targets[start:start + 64]
        batch = commands[start:start + 64]
        request = Request(base, data=json.dumps(batch).encode(), headers={"Content-Type": "application/json"})
        reply = exchange(opener, request)
        if not isinstance(reply, list) or not len(group) <= len(reply) <= len(batch):
            continue
        for (key, name), row in zip(group, reply):
            if stat := counters(row):
                result[key] = stat
        if scheduled:
            extra.extend(reply[len(group):])
            extra.extend([None] * (len(batch)-len(reply)))
    return result, extra


def record(c, values, now):
    # Keep one sample per hour for a month and one per five minutes for a day.
    # Preserve the sample just before the left edge for the first delta.
    last = c.traffic_frames.order_by("-stamp").values_list("stamp", flat=True).first()
    if last is not None and now <= last:
        return
    ttl = 360
    if last is None or now // IDLE != last // IDLE:
        ttl = DAY + IDLE
    if last is None or now // 3600 != last // 3600:
        ttl = 30 * DAY + margin(30 * DAY)
    # Write first inside the transaction so concurrent SQLite collectors
    # never have to upgrade a shared read lock. A second writer can race
    # with the timestamp check above, especially during a live view.
    try:
        with transaction.atomic():
            TrafficFrame.objects.create(connection=c, stamp=now, expires=now + ttl, counters=values)
            if not c.traffic_frames.filter(stamp__gt=now).exists():
                update_periods(c, interface_map(c), values, now)
    except IntegrityError:
        if not c.traffic_frames.filter(stamp=now).exists():
            raise


def differences(frames, max_gap, breaks=None):
    """Deltas only between adjacent valid observations of the same interface."""
    for (before, left), (after, right) in zip(frames, frames[1:]):
        dt = after - before
        if not 0 < dt <= max_gap:
            continue
        for key in right.keys() & left.keys():
            if breaks and crosses_boundary(breaks, key, before, after):
                continue
            rx, tx = (a - b for a, b in zip(right[key], left[key]))
            if rx >= 0 and tx >= 0:
                yield key, before, after, rx, tx


def recent(frames, now, breaks=None):
    series = {}
    for key, before, after, rx, tx in differences(frames, LIVE * 3, breaks):
        if after > now - IDLE:
            series.setdefault(key, []).append([after, rx, tx, after - before])
    return series


def margin(period):
    # A three-hour check can land on the following two-minute scheduler tick.
    return 3 * 3600 + 600 if period >= DAY else 420


def history(frames, now, period, key, breaks=None):
    # Integrate each observation over its actual time range. Missing buckets
    # stay null; coverage prevents a short sample being treated as an entire day.
    # For a WAN aggregate, coverage is measured in interface-seconds.
    keys = {key} if isinstance(key, str) else key
    width = PERIODS[period]
    start = now - period
    rows = [None] * (period // width)
    peaks = [0, 0]
    for name, a, b, rx, tx in differences(frames, margin(period), breaks):
        if name not in keys or b <= start or a >= now:
            continue
        for j, value in enumerate((rx, tx)):
            peaks[j] = max(peaks[j], round(value * 8 / (b - a)))
        pos = max(a, start)
        while pos < min(b, now):
            idx = (pos - start) // width
            end = min(b, start + (idx + 1) * width)
            if rows[idx] is None:
                rows[idx] = [0, 0, 0]
            for j, value in enumerate((rx, tx)):
                rows[idx][j] += (value * (end - a) // (b - a)
                                 - value * (pos - a) // (b - a))
            rows[idx][2] += end - pos
            pos = end
    return {"start": start, "step": width, "rows": rows, "peaks": peaks}


@never_cache
@require_POST
def read(request, pk, connection_pk):
    c = get_object_or_404(Connection.objects.select_related("wg_peer__router__wireguardlease"),
                          router__owner=request.user, router_id=pk, pk=connection_pk)
    key = request.POST.get("interface", "")
    try:
        period = int(request.POST.get("period", 300))
    except ValueError:
        return HttpResponseBadRequest()
    items = interface_map(c)
    if period not in PERIODS or (key and key not in items) or (period != 300 and not key):
        return HttpResponseBadRequest()
    now = int(time())
    online = available(c)
    if online and key and period == 300:
        watch, created = TrafficWatch.objects.get_or_create(connection=c, defaults={"until": now + 20})
        if not created and watch.until <= now + 10:
            TrafficWatch.objects.filter(pk=c.pk, until=watch.until).update(until=now + 20)
    qs = c.traffic_frames.filter(stamp__lte=now).order_by("stamp").values_list("stamp", "counters")
    frames = list(qs.filter(stamp__gte=now - 315))
    last, samples = frames[-1] if frames else (None, {})
    earliest = now - period - margin(period)
    totals, previous, breaks = summaries(c, items, key, now, earliest)
    payload = {"totals": totals, "previous": previous, "now": now, "online": online, "stamp": last,
               "known": list(samples), "live": recent(frames, now, breaks)}
    if period != 300:
        payload["history"] = history(list(qs.filter(stamp__gte=earliest)), now, period, key, breaks)
    return JsonResponse(payload)
