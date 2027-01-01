"""Accounting from existing RCI observations. No network access."""
from bisect import bisect_right

from django.db.models import Q

from .models import TrafficPeriod

RETENTION = 30 * 86400
# Diagnostics are timestamped at the start of the status request.
JITTER = 30


def epochs(c, item):
    # A live stat sample may reuse diagnostics which are several hours old.
    result = {}
    for key, checked, seconds in (("boot", c.diagnostics_at, c.uptime_seconds),
                                  ("link", c.interfaces_at, item.get("uptime_seconds"))):
        if checked and seconds and seconds > 0:
            result[key] = int(checked.timestamp()) - seconds
    return result


def boundary(period, item, starts, counts):
    state = period.state
    if state.get("device") and item.get("rci_id") and state["device"] != item["rci_id"]:
        return "device"
    for key, start in starts.items():
        # A later start can be detected even when the new uptime is longer
        # than the old one. Ignore small shifts from network latency.
        # A live counter reset may already have opened the new period
        # before the next diagnostics report its start time.
        if start > period.started and start > state.get(key, period.updated) + JITTER:
            return key
    if state.get("offline") and item.get("status_key") == "online":
        return "link"
    if any(n < old for n, old in zip(counts, state["last"])):
        return "reset"


def update_periods(c, items, values, now):
    active = {p.interface: p for p in c.traffic_periods.filter(closed=False)}
    changed, created = [], []
    for key, item in items.items():
        period = active.get(key)
        counts = values.get(key)
        status = item.get("status_key")
        if counts is None:
            # Even without counters a confirmed disconnection matters.
            if period and status == "offline" and not period.state.get("offline"):
                period.state["offline"] = True
                changed.append(period)
            continue
        starts = epochs(c, item)
        reason = boundary(period, item, starts, counts) if period else "initial"
        if reason:
            base = [0, 0]
            if period:
                period.closed = True
                period.state["ended_by"] = reason
                changed.append(period)
                # Reconnects do not always clear byte counters. If either
                # direction could retain old bytes, count from this observation.
                if reason != "device" and any(n and n >= old for n, old in zip(counts, period.state["last"])):
                    base = counts
            period = TrafficPeriod(connection=c, interface=key, started=now,
                                   state={"reason": reason, "base": base})
            created.append(period)
        else:
            changed.append(period)
        period.updated = now
        period.state.update(starts, last=counts, device=item.get("rci_id"))
        if status in ("online", "offline"):
            period.state["offline"] = status == "offline"
    if changed:
        TrafficPeriod.objects.bulk_update(changed, ["state", "updated", "closed"])
    if created:
        TrafficPeriod.objects.bulk_create(created)


def summary(period):
    state = period.state
    rx, tx = (n - base for n, base in zip(state["last"], state["base"]))
    return {"rx": rx, "tx": tx, "total": rx + tx, "updated": period.updated,
            "started": period.started, "observed": any(state["base"]), "reason": state["reason"]}


def summaries(c, items, key, now, earliest):
    current, previous, breaks = {}, [], {}
    # The dashboard needs all period boundaries for its selected uplinks.
    if key is None:
        relevant = Q(interface__in=list(items)) & (Q(closed=False) | Q(started__gte=earliest))
    else:
        relevant = Q(closed=False) | Q(interface=key) | Q(started__gte=now - 315)
    periods = c.traffic_periods.filter(relevant, updated__range=(now - RETENTION, now))
    for period in periods.order_by("started"):
        name = period.interface
        if name not in items:
            continue
        if not period.closed:
            current[name] = summary(period)
        elif name == key:
            previous.append(dict(summary(period), ended_by=period.state["ended_by"]))
        if period.started >= earliest and period.state["reason"] != "initial":
            breaks.setdefault(name, []).append(period.started)
    # Before the first check after upgrading, show cached counters as-is.
    if not current:
        frame = c.traffic_frames.filter(stamp__range=(now - RETENTION, now)).order_by("-stamp").first()
        if frame:
            for name, (rx, tx) in frame.counters.items():
                if name in items:
                    current[name] = {"rx": rx, "tx": tx, "total": rx + tx, "updated": frame.stamp}
    return current, previous[::-1], breaks


def crosses_boundary(breaks, key, before, after):
    starts = breaks.get(key, ())
    return bisect_right(starts, before) != bisect_right(starts, after)
