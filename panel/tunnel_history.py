"""Availability as observed by the hub, independently of router sign-in."""
from datetime import datetime
import logging
from time import time

from django.db import DatabaseError
from django.utils import timezone

from .models import TunnelObservation, WireGuardPeer

DAY = 86400
MAX_GAP = 180


def observe():
    now = int(time())
    try:
        # Keep recording independent from the transaction that updates hub state.
        rows = [TunnelObservation(peer=p, stamp=int(p.checked_at.timestamp()), state=p.tunnel[0])
                for p in WireGuardPeer.objects.filter(deleting=False, enabled=True)
                if p.checked_at and 0 <= now - int(p.checked_at.timestamp()) <= MAX_GAP]
        TunnelObservation.objects.bulk_create(rows, ignore_conflicts=True)
        TunnelObservation.objects.filter(stamp__lt=now-DAY).delete()
    except DatabaseError:
        logging.getLogger(__name__).warning("Could not save tunnel observations")


def summary(peer):
    if not peer.enabled:
        return None
    now = int(time())
    start = now - DAY
    slots = ["unknown"] * 48
    outages = []
    previous = None
    for stamp, state in peer.observations.filter(stamp__range=(start, now)).order_by("stamp").values_list("stamp", "state"):
        index = min(47, (stamp-start)//1800)
        if previous is not None and stamp - previous > MAX_GAP:
            previous = None
        if state == "offline":
            if previous is None:
                outages.append([stamp, stamp])
            else:
                outages[-1][1] = stamp
            previous = stamp
            slots[index] = "offline"
        else:
            previous = None
            if state == "online" and slots[index] != "offline":
                slots[index] = "online"
    if all(s == "unknown" for s in slots):
        return None
    tz = timezone.get_current_timezone()
    return {"slots": slots, "count": len(outages),
            "events": [(datetime.fromtimestamp(a, tz), datetime.fromtimestamp(b, tz))
                       for a, b in reversed(outages[-5:])]}
