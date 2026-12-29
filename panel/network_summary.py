"""Client card statistics. Rendering never initiates a connection."""
from collections import Counter
from datetime import datetime
from ipaddress import ip_address
import re
from time import time

from django.utils import timezone

from . import traffic
from .models import NetworkSnapshot
from .traffic_periods import JITTER

DAY = traffic.DAY
STEP = DAY // 8
GAP = traffic.margin(DAY)
HOST_LIMIT = 512
MEDIA = (("5", "5 ГГц"), ("2.4", "2,4 ГГц"), ("6", "6 ГГц"), ("lan", "Кабель"),
         ("wifi", "Wi-Fi"), ("other", "Другие"))


def rows(data, path):
    for field in path.split("/"):
        if isinstance(data, dict) and field in data:
            data = data[field]
    if isinstance(data, dict) and "mac" in data:
        return [data]
    if isinstance(data, list) and len(data) <= HOST_LIMIT:
        return data


def mac_address(item):
    if isinstance(item, dict):
        mac = str(item.get("mac", "")).lower().replace("-", ":")
        if re.fullmatch(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}", mac) and mac != "00:00:00:00:00:00":
            return mac


def number(value):
    if re.fullmatch(r"-?\d{1,12}", str(value)):
        return int(value)


def reported_band(info):
    band = str(info.get("band", "")).lower().replace(" ", "").removesuffix("ghz")
    frequency = number(info.get("frequency")) or 0
    if band in ("2.4", "2", "2,4") or 2400 <= frequency < 2500:
        return "2.4"
    if band == "5" or 4900 <= frequency < 5925:
        return "5"
    if band == "6" or 5925 <= frequency <= 7125:
        return "6"


def radio_bands(interfaces):
    # Resolve the reported AP to its actual radio, independent of numbering.
    result = {}
    for item in interfaces:
        radio = str(item.get("rci_id", ""))
        if not re.fullmatch(r"WifiMaster[0-9]+", radio):
            continue
        band = reported_band(item)
        channel = number(item.get("channel")) or 0
        if band in ("2.4", "5", "6"):
            result[radio] = band
        elif 1 <= channel <= 14:
            result[radio] = "2.4"
        elif 32 <= channel <= 177:
            result[radio] = "5"
    return result


def medium(host, station, mws, signal, radios):
    for info in (station, mws, host):
        band = reported_band(info)
        if band:
            return band
    for info in (station, mws, host):
        ap = str(info.get("ap", "")).split("/", 1)[0]
        if ap in radios:
            return radios[ap]
    if station or signal is not None or mws.get("ap") or host.get("ap") or host.get("ssid"):
        return "wifi"
    via = str(host.get("via", "")).lower()
    if (mws.get("port") is not None or via in ("wired", "lan", "port")
            or via.startswith(("ethernet", "gigabitethernet", "fastethernet"))):
        return "lan"
    return "other"


def normalize(hosts, stations, interfaces=()):
    radios = radio_bands(interfaces)
    wifi = {mac: row for row in stations if (mac := mac_address(row))
            and row.get("authenticated") not in (False, "no", "0")}
    devices = {}
    for host in hosts:
        mac = mac_address(host)
        if not mac:
            continue
        station = wifi.get(mac, {})
        mws = host.get("mws") if isinstance(host.get("mws"), dict) else {}
        active = host.get("active")
        if active in (True, "yes", "true", "1"):
            online = True
        elif active in (False, "no", "false", "0"):
            online = False
        else:
            online = True if station else {"up": True, "down": False}.get(str(host.get("link")))
        if mac in devices and (devices[mac]["online"] is True or online is not True):
            continue
        try:
            ip = str(ip_address(str(host.get("ip", ""))))
        except ValueError:
            ip = ""
        name = next((v.strip()[:80] for v in (host.get("name"), host.get("hostname"))
                     if isinstance(v, str) and v.strip()), "")
        signal = number(station.get("rssi", mws.get("rssi", host.get("rssi"))))
        if signal is not None and not -130 <= signal < 0:
            signal = None
        kind = host.get("device-type")
        devices[mac] = {"name": name, "ip": ip, "online": online,
                        "kind": kind[:48] if isinstance(kind, str) else "",
                        "medium": medium(host, station, mws, signal, radios), "signal": signal,
                        "counts": traffic.byte_pair(host), "uptime": number(host.get("uptime"))}
    return devices if devices or not hosts else None


def read_hosts(reply, interfaces=()):
    if reply:
        hosts = rows(reply[0], "show/ip/hotspot/host")
        stations = rows(reply[1], "show/associations/station") if len(reply) > 1 else None
        if hosts is not None:
            return normalize(hosts, stations or [], interfaces)


def save_snapshot(c, now, hosts):
    boot = None
    if c.diagnostics_at and c.uptime_seconds is not None and c.interfaces_at == c.diagnostics_at:
        boot = int(c.diagnostics_at.timestamp()) - c.uptime_seconds
    fields = {"hosts": hosts, "boot": boot}
    if c.diagnostics_at and c.diagnostics_at == c.interfaces_at:
        fields.update(cpu=c.cpu_load, memory=c.memory_percent)
    NetworkSnapshot.objects.get_or_create(connection=c, stamp=now, defaults=fields)


def expire_snapshots(now):
    NetworkSnapshot.objects.filter(stamp__lt=now - DAY - GAP).delete()


def wan_key(items):
    # Don't combine a physical port, its VLAN and a VPN carrying the same packets.
    candidates = [k for k, item in items.items() if item.get("wan")]
    primary = [k for k in candidates if items[k].get("default_route")]
    candidates = primary or candidates
    active = [k for k in candidates if items[k].get("status_key") == "online"]
    candidates = active or candidates
    if not candidates:
        candidates = [k for k, v in items.items() if v["name"].casefold() in ("wan", "isp")]
    return candidates[0] if len(candidates) == 1 else None


def wan_history(c, key, end):
    start = end - DAY - GAP
    # Limit the day view to one interface and retain missing observations.
    frames = [(t, {key: data[key]} if key in data else {})
              for t, data in c.traffic_frames.filter(stamp__range=(start, end)).order_by("stamp")
              .values_list("stamp", "counters").iterator()]
    breaks = [p.started for p in c.traffic_periods.filter(interface=key, started__range=(start, end))
              .order_by("started") if p.state["reason"] != "initial"]
    rows = traffic.history(frames, end, DAY, key, {key: breaks})["rows"]
    bins = []
    for i in range(0, len(rows), 6):
        group = [r for r in rows[i:i+6] if r]
        bins.append(tuple(map(sum, zip(*group))) if group else None)
    return bins


def device_usage(samples, start):
    """Count only measured, continuous intervals. Never equate host bytes with WAN bytes."""
    totals = Counter()
    coverage = Counter()
    for before, after in zip(samples, samples[1:]):
        dt = after.stamp - before.stamp
        if not (0 < dt <= GAP and after.stamp > start and before.hosts and after.hosts):
            continue
        if after.boot and after.boot > (before.boot or before.stamp) + JITTER:
            continue
        seconds = min(dt, after.stamp - start)
        for mac in before.hosts.keys() & after.hosts.keys():
            a, b = before.hosts[mac], after.hosts[mac]
            if not a["counts"] or not b["counts"] or a["online"] is False or b["online"] is False:
                continue
            if a["uptime"] and b["uptime"] and b["uptime"] + JITTER < a["uptime"] + dt:
                continue
            rx, tx = (n - old for n, old in zip(b["counts"], a["counts"]))
            if min(rx, tx) >= 0:
                totals[mac] += (rx + tx) * seconds // dt
                coverage[mac] += seconds
    return totals, coverage


def volume(value):
    n = value
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ", "ЭБ"):
        if n < 1000 or unit == "ЭБ":
            return f"{n:.2f}".rstrip("0").rstrip(".").replace(".", ",") + " " + unit
        n /= 1000


def date(stamp):
    return datetime.fromtimestamp(stamp, tz=timezone.get_current_timezone())


def device_icon(host):
    model = (host["kind"] + " " + host["name"]).casefold()
    for icon, terms in (("laptop", ("macbook", "laptop", "ноутбук", "computer", "desktop")),
                        ("phone", ("iphone", "phone", "телефон", "android", "xiaomi", "galaxy")),
                        ("game", ("playstation", "xbox", "console", "nintendo"))):
        if any(term in model for term in terms):
            return icon
    return "globe"


def inventory(samples, start):
    latest = next((s for s in reversed(samples) if s.hosts is not None and s.stamp > start), None)
    if not latest:
        return None
    totals, coverage = device_usage(samples, start)
    last_seen = {}
    known = {}
    for sample in samples:
        for mac, host in (sample.hosts or {}).items():
            known[mac] = host
            if host["online"]:
                last_seen[mac] = sample.stamp

    def device(mac):
        host = known[mac]
        return dict(mac=mac, icon=device_icon(host), name=host["name"] or host["ip"] or mac, ip=host["ip"], kind=host["kind"],
                    online=host["online"], signal=host["signal"] if host["online"] else None,
                    via=dict(MEDIA).get(host["medium"]), seen=date(last_seen[mac]) if mac in last_seen else None,
                    usage=volume(totals[mac]) if mac in totals else None)

    devices = sorted((device(m) for m in latest.hosts), key=lambda h: (h["online"] is not True, h["name"].lower()))
    online = Counter(h["medium"] for h in latest.hosts.values() if h["online"] is True)
    media = [(label, online[k]) for k, label in MEDIA if online[k]]
    ranking = [(mac, n) for mac, n in totals.most_common() if n]
    total = sum(totals.values())
    rest = sum(n for _, n in ranking[3:])
    return dict(devices=devices, stamp=date(latest.stamp), online=sum(online.values()),
                offline=sum(d["online"] is False for d in devices),
                unknown=sum(d["online"] is None for d in devices),
                media=media if online.keys() != {"other"} else [],
                top=[dict(device(m), percent=max(1, round(100*n/total)),
                          share=f"{round(100*n/total)} %" if 100*n >= total else "<1 %")
                     for m, n in ranking[:3]],
                rest=volume(rest) if rest else None, total=volume(total) if ranking else None,
                partial=any(coverage[m] < DAY for m in latest.hosts.keys() | totals.keys()),
                counters=any(h["counts"] and h["online"] is not False for h in latest.hosts.values()))


def dashboard(c):
    now = int(time())
    samples = list(c.network_snapshots.filter(stamp__range=(now-DAY-GAP, now)).order_by("stamp"))
    items = traffic.interface_map(c)
    key = wan_key(items)
    end = samples[-1].stamp if samples else now
    result = {"source": c.name, "wan_selected": bool(key),
              "missing_hosts": bool(samples and samples[-1].hosts is None)}
    if end <= now - DAY:
        end = now
    bins = wan_history(c, key, end) if key else [None] * 8
    start = end - DAY
    result.update(lan=inventory(samples, start), end=date(end))
    if any(bins):
        rx, tx, coverage = map(sum, zip(*(r for r in bins if r)))
        result["wan"] = dict(name=items[key]["name"], rx=volume(rx), tx=volume(tx),
                             total=volume(rx+tx), incoming=rx, outgoing=tx, partial=coverage < DAY)
    points = []
    for i, row in enumerate(bins):
        t = start + (i+1)*STEP
        # Small scheduler offsets should not shift a measurement by a full bin.
        sample = min((s for s in samples if t-STEP//2 < s.stamp <= t+STEP//2),
                     key=lambda s: abs(s.stamp-t), default=None)
        online = None
        if sample and sample.hosts is not None:
            online = sum(h["online"] is True for h in sample.hosts.values())
        points.append(dict(start=date(t-STEP), time=date(t), checked=date(sample.stamp) if sample else None,
                           usage=volume(row[0]+row[1]) if row else None,
                           amount=row[0]+row[1] if row else None, online=online,
                           partial=row and row[2] < STEP))
    for field in ("amount", "online"):
        peak = max(p[field] or 0 for p in points) or 1
        for p in points:
            if p[field] is not None:
                p[field + "_height"] = max(1, round(p[field]*100/peak)) if p[field] else 0
    result["points"] = points
    return result
