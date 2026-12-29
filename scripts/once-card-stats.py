"""Check RCI field formats on a single active profile. Print no user data or identifiers."""
from collections import Counter
import json
import re
from panel import network_summary as net, traffic
from panel.management.commands.check_status import connection_opener, _interface_records
from panel.models import Connection
from panel.wg_onboarding import login_lock

allowed = set("""ip mac band freq frequency channel channel-width width channel-number control-channel
id name type link state interface interface-name via active port speed rx tx ap ap-name radio wifi
access-point authenticated connected rssi mode standard wifi-standard mws uptime last-seen
rxbytes txbytes rx-bytes tx-bytes rxbytes64 txbytes64 rx-bytes64 tx-bytes64 bytes
rxpackets txpackets rxrate txrate tx-rate rx-rate received sent ssid station host
traffic statistics stat counters stats global defaultgw security-level association bssid
tx-packets rx-packets system-name wireless wifi-master band-name rxbyte txbyte
rx-speed tx-speed rxerrors txerrors band-id device-type""".split())


def describe(v):
    if isinstance(v,dict):
        return "object(" + ",".join(sorted(set(v) & allowed)) + ")"
    if isinstance(v,list):
        return "array:" + (describe(v[0]) if v else "empty")
    if v is None:
        return "absent"
    if isinstance(v,bool):
        return "flag"
    if isinstance(v,(float,int)):
        return type(v).__name__ + ("+" if v>0 else "0" if not v else "-")
    if isinstance(v,str):
        if re.fullmatch(r"[0-9]+",v):
            return "digits"
        if re.fullmatch(r"(?i)(?:wifimaster[0-9]+(?:/accesspoint[0-9]+)?|(?:gigabit|fast)?ethernet[0-9]+(?:/[0-9]+)?|bridge[0-9]+|[25](?:\.4)?\s?ghz)",v):
            return v
    return "text"


def report(tag, data):
    print("SHAPE",tag, len(data), sorted({k for h in data for k in h if k in allowed}))
    for k in ("via","interface","ap","radio","port","band","channel","frequency","rxbytes","txbytes","uptime","rx","tx","stat","mws","traffic"):
        if any(k in h for h in data):
            print("FIELD",tag,k, dict(Counter(describe(h.get(k)) for h in data)))


def check(c):
    opener=connection_opener(c,purpose="Проверка формата счётчиков и диапазонов Wi-Fi")
    _,reply=traffic._sample(c,opener,scheduled=True)
    hosts=net.rows(reply[0],"show/ip/hotspot/host")
    stations=net.rows(reply[1],"show/associations/station")
    report("active",[h for h in hosts if h.get("active")])
    report("idle",[h for h in hosts if not h.get("active")])
    report("wifi",stations)
    print("MATCH",len({net.mac_address(h) for h in hosts}&{net.mac_address(s) for s in stations}))
    with opener.open(c.endpoint.rstrip("/")+"/rci/show/interface",timeout=6) as response:
        items=_interface_records(json.loads(response.read(131072)))
    report("radio",[i for i in items if str(i.get("id","")).startswith("WifiMaster")])
    for h in items:
        if str(h.get("id","")).startswith("WifiMaster") and "/" not in h["id"]:
            print("RADIO",describe(h["id"]),{k:str(h[k]) for k in ("channel","frequency","band") if k in h and re.fullmatch(r"[0-9. ]{1,6}(?:[MG]Hz)?",str(h[k]))})
    print("SOURCES", sum(bool(traffic.counters(h)) for h in stations),sum(bool(traffic.counters(h)) for h in hosts))
profiles = Connection.objects.filter(wg_peer__enabled=True,wg_peer__deleting=False,wg_peer__registered=True).order_by("router__name")
if profiles.count()==5:
    peer=profiles[2].wg_peer_id
    try:
        with login_lock(peer):
            c=profiles.select_related("wg_peer__router__wireguardlease").get(wg_peer_id=peer)
            if traffic.available(c):
                check(c)
    except Exception as error:
        print("CHECK_FAILED",type(error).__name__)
