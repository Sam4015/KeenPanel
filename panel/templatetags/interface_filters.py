"""Presentation categories for the router's original interface group names."""
from django import template

from panel.network_summary import MOBILE, WIRED

register = template.Library()

CATEGORIES = (
    ("Ethernet и DSL", "ethernet", WIRED | {"usbdsl", "dsl", "adsl", "vdsl", "pppoe"}),
    ("Туннели и прокси", "shield", {
        "opkgtun", "proxy", "wireguard", "amneziawg", "openvpn", "ipsec", "l2tp",
        "pptp", "sstp", "gre", "ipip", "eoip", "zerotier",
    }),
    ("Wi-Fi", "wifi", {"accesspoint", "wifimaster", "wifistation", "wifi", "wificlient"}),
    ("Локальная сеть", "lan", {"bridge", "port", "vlan", "switch", "bonding"}),
    ("Мобильная сеть", "phone", MOBILE),
    ("Другие", "more", set()),
)


@register.filter
def interface_categories(groups):
    by_type = {kind: icon for _, icon, kinds in CATEGORIES for kind in kinds}
    buckets = {icon: [] for _, icon, _ in CATEGORIES}
    for group in groups:
        name = group["name"]
        buckets[by_type.get(name.casefold(), "more")].append(name)
    categories = [{"title": title, "icon": icon, "names": buckets[icon]}
                  for title, icon, _ in CATEGORIES if buckets[icon]]
    if categories:
        initial = next((item for item in categories if item["icon"] == "shield"), categories[0])
        initial["open"] = True
    return categories
