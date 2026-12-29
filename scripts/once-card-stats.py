"""One diagnostic pass. Use existing authorization, no config writes or schedule changes."""
from time import time
from urllib.error import HTTPError

from django.utils import timezone
from panel import network_summary as net, traffic
from panel.management.commands.check_status import connection_opener
from panel.models import Connection
from panel.wg_onboarding import login_lock


def inspect_card(c):
    now = int(time())
    items = traffic.interface_map(c)
    key = net.wan_key(items)
    summary = net.dashboard(c)
    recent = c.network_snapshots.filter(stamp__range=(now-net.DAY, now))
    latest = recent.order_by("-stamp").first()
    frames = c.traffic_frames.filter(stamp__range=(now-net.DAY, now))
    elapsed = (now-int(c.checked_at.timestamp()))//60 if c.checked_at else None
    metrics = dict(ready=traffic.available(c), last_check_min=elapsed, ifaces=len(items),
                   wan_candidates=sum(bool(i.get("wan")) for i in items.values()),
                   selected=bool(key), frames=frames.count(), snapshots=recent.count(),
                   with_list=recent.filter(hosts__isnull=False).count(),
                   wan_shown=bool(summary.get("wan")), lan_shown=bool(summary.get("lan")),
                   ranking=bool((summary.get("lan") or {}).get("top")))
    print("CARD", metrics, flush=True)
    if not metrics["ready"]:
        return
    if latest and latest.stamp >= now-net.STEP and latest.hosts is not None:
        hosts = latest.hosts
        print("SOURCE stored", flush=True)
    else:
        opener = connection_opener(c, purpose="Проверка статистики локальной сети и WAN")
        values, reply = traffic._sample(c, opener, scheduled=True)
        hosts = net.read_hosts(reply)
        hotspot = net.rows(reply[0], "show/ip/hotspot/host") if reply else None
        stations = net.rows(reply[1], "show/associations/station") if len(reply)>1 else None
        print("SOURCE live", dict(iface_counts=len(values), wan_counter=key in values,
              replies=len(reply), hotspot=len(hotspot) if hotspot is not None else None,
              stations=len(stations) if stations is not None else None), flush=True)
        if hotspot:
            allowed = ("rxbytes", "txbytes", "rx-bytes", "tx-bytes", "rx", "tx", "stat", "statistics",
                       "traffic", "bytes", "mac", "mws", "active", "link", "uptime", "band", "via")
            print("FIELDS", [k for k in allowed if any(isinstance(h, dict) and k in h for h in hotspot)])
    if hosts is None:
        print("LAN unavailable")
        return
    online = [h for h in hosts.values() if h["online"]]
    print("LAN", dict(known=len(hosts), online=len(online),
          band=sum(h["medium"] in ("2.4", "5", "6") for h in online),
          wired=sum(h["medium"]=="lan" for h in online),
          counters=sum(h["counts"] is not None for h in hosts.values()),
          nonzero=sum(bool(h["counts"] and sum(h["counts"])) for h in hosts.values())), flush=True)


profiles = Connection.objects.filter(wg_peer__enabled=True, wg_peer__deleting=False,
                                     wg_peer__registered=True).order_by("router__name")
print("REPORT", timezone.localtime().strftime("%H:%M"), "profiles", profiles.count())
if profiles.count() <= 5:
    for index, peer in enumerate(list(profiles.values_list("wg_peer_id", flat=True)), 1):
        print("INDEX", index, flush=True)
        try:
            with login_lock(peer):
                inspect_card(profiles.select_related("wg_peer__router__wireguardlease").get(wg_peer_id=peer))
        except HTTPError as error:
            print("CHECK_HTTP", int(error.code))
            error.close()
        except Exception as error:
            print("CHECK_FAILED", type(error).__name__)
