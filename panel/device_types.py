"""Offline categories for LAN hosts. No address or client-specific rules."""
import re
from typing import NamedTuple

# Specific families come before shared words (e.g. Android TV Box, Galaxy Tab).
# A manufacturer or operating system alone is not enough to assign a type.
CATEGORIES = {
    "vacuum": ("Робот-пылесос", r"roborock|roomba|(?:robot ?)?vacuum|пылесос"),
    "box": ("ТВ-приставка", r"tanix|(?:mi|tv) ?box|apple ?tv|fire ?tv|chromecast|set ?top ?box|тв приставка|"
                              r"media ?player|медиаплеер|тв стик|tv stick|nvidia shield"),
    "tv": ("Телевизор", r"tv|smart ?tv|телевизор|(?:lg ?)?webos ?tv|bravia|tcl (?:\d{2})?[cpq]\d+[a-z]*"),
    "tablet": ("Планшет", r"ipad(?:air|pro|mini)?\d*|tablet|планшет|galaxy ?tab\w*|(?:xiaomi|redmi|mi) ?pad\d*|"
                           r"matepad|sm [tx]\d{3}\w*"),
    "laptop": ("Ноутбук", r"macbook(?:air|pro)?\d*|laptop|notebook|ноутбук|thinkpad|ideapad|xiaoxin(?:pro\d*)?|"
                           r"zenbook|vivobook|matebook|elitebook|probook|chromebook|ноут"),
    "game": ("Игровая консоль", r"playstation\d*|ps[345]|xbox|nintendo|game ?console|консоль|steam deck"),
    "watch": ("Умные часы", r"(?:apple|smart|galaxy|pixel|huawei) ?watch\d*|умные часы"),
    "phone": ("Смартфон", r"iphone\d*(?:pro(?:max)?|plus|mini|se)?|(?:smart|mobile ?)?phone|смартфон|телефон|"
                           r"galaxy ?[asmfz]\d+\w*|sm [agsmf]\d{3}\w*|redmi ?(?:note ?)?\d+\w*|pixel ?\d+\w*|"
                           r"poco ?[mfx]\d+\w*|oneplus ?\d+\w*|айфон"),
    "desktop": ("Компьютер", r"desktop|computer|pc|imac|mac mini|компьютер|пк"),
    "printer": ("Принтер", r"printer|принтер|мфу|laserjet|deskjet|officejet|pixma|epson[0-9a-f]{6,12}"),
    "camera": ("Камера", r"(?:ip ?|web ?)?camera|ip ?cam|видеокамера|камера|видеонаблюдение"),
    "speaker": ("Колонка", r"speaker|колонка|homepod|yandex ?station\w*|яндекс станция|google home|echo dot"),
    "nas": ("Сетевое хранилище", r"nas|diskstation|truenas|сетевое хранилище"),
    "router": ("Роутер", r"router|роутер|маршрутизатор|keenetic"),
}
PATTERNS = [(key, re.compile(rf"\b(?:{pattern})\b")) for key, (_, pattern) in CATEGORIES.items()]
UNSPECIFIED = {"", "-", "0", "none", "n/a", "unknown", "unknown device", "other", "generic", "device",
               "неизвестно", "неизвестное устройство", "другое", "не определён", "не определен", "устройство"}


class DeviceType(NamedTuple):
    label: str
    icon: str
    inferred: bool


def classify(value):
    words = re.sub(r"[\W_]+", " ", value.casefold()).strip()
    for key, pattern in PATTERNS:
        if pattern.search(words):
            return key
    return ""


def hostname_hint(host, station, name):
    """Keep only a category when a user alias hides the original hostname."""
    for value in (host.get("hostname"), station.get("hostname"), station.get("name")):
        if isinstance(value, str) and (text := value.strip()[:80]) and text != name:
            key = classify(text)
            if key:
                return key
    return ""


def device_type(host):
    """Prefer a reported type. Infer at read time for pre-existing snapshots."""
    reported = (host.get("kind") or "").strip()
    if reported.casefold() not in UNSPECIFIED:
        key = classify(reported)
        if key and reported.isascii():
            return DeviceType(CATEGORIES[key][0], key, False)
        return DeviceType(reported, key or "globe", False)
    key = classify(host["name"]) or host.get("kind_hint")
    if key in CATEGORIES:
        return DeviceType(CATEGORIES[key][0], key, True)
    return DeviceType("", "globe", False)
