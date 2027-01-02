"""One transition stream per router, independent of the notification inbox."""
from django.db import transaction

from .models import Connection, InterfaceSnapshot, Router
from .notifications import record

GROUPS = {"gigabitethernet", "xgigabitethernet", "opkgtun", "proxy", "wireguard", "pppoe"}


def system_id(row):
    return str(row.get("rci_id") or row.get("name") or "").strip()


def inventory(rows):
    """Match stable RCI IDs, never a user-editable description or list position."""
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        kind = str(row.get("type") or "").strip().casefold()
        name = system_id(row)
        if kind in GROUPS and name:
            key = name.casefold()
            # Ambiguous entries within one snapshot are not evidence of a change.
            description = str(row.get("description") or "").strip()
            title = name
            if description and description.casefold() != key:
                title = f"{description} ({name})"
                if len(title) > 137:
                    title = name
            result[key] = (title, row.get("status_key")) if key not in result else None
    return {key: value for key, value in result.items() if value}


def alert_enabled(settings, key):
    return settings.get("default", True) != (key in settings.get("exceptions", ()))


def alert_map(router, connections):
    # One physical interface can be visible through multiple access paths.
    keys = {key for c in connections for key in inventory(c.interfaces_data or [])}
    return {key: alert_enabled(router.interface_alerts, key) for key in keys}


def card_rows(source, states, alerts):
    """Overlay newer observations without altering RCI data or traffic keys."""
    known = inventory(source.interfaces_data)
    checked = source.interfaces_at.timestamp() if source.interfaces_at else 0
    for row in source.interface_items:
        name = system_id(row)
        key = name.casefold()
        item = dict(row, system_id=name)
        if key in known and str(row.get("type") or "").strip().casefold() in GROUPS:
            status, stamp = states.get(key, (None, 0))
            if stamp > checked and status in ("online", "offline"):
                item.update(status_key=status, status="Подключён" if status == "online" else "Отключён")
            item.update(alert_key=key, alerts_enabled=alerts[key], observed_us=round(max(checked, stamp) * 1_000_000))
        yield item


def resolve(rows, label):
    """Match only a unique known ID or alias, including collisions with untracked types."""
    matches = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if any(str(row.get(field) or "").strip().casefold() == label
               for field in ("rci_id", "name", "description")):
            matches.append(str(row.get("rci_id") or row.get("name") or "").strip().casefold())
    return matches[0] if label and len(matches) == 1 else None


def observe(connection, changes, at, *, previous, source):
    """Called in the same transaction as the accepted check or Syslog datagram."""
    if not changes:
        return
    router = Router.objects.select_for_update().get(pk=connection.router_id)
    snapshot, new = InterfaceSnapshot.objects.select_for_update().get_or_create(router=router)
    states = snapshot.states
    if new:
        # Seed existing installations from the most recent prior RCI snapshot.
        when, rows = previous
        other = (router.connections.exclude(pk=connection.pk).filter(interfaces_at__isnull=False)
                 .order_by("-interfaces_at").values_list("interfaces_at", "interfaces_data").first())
        if other and (not when or other[0] > when):
            when, rows = other
        if when:
            states.update({key: [status, when.timestamp()] for key, (_, status) in inventory(rows).items()
                           if status in ("online", "offline")})

    stamp = at.timestamp()
    emitted = 0
    for key, (name, status) in changes.items():
        old, seen = states.get(key, (None, 0))
        if status not in ("online", "offline") or stamp <= seen:
            continue
        states[key] = [status, stamp]
        if old is None or old == status or not alert_enabled(router.interface_alerts, key):
            continue
        emitted += 1
        online = status == "online"
        record(router.owner_id, "success" if online else "warning",
               "Снова доступен" if online else "Интерфейс недоступен",
               interface_title=f"{router.name} · {name}", interface_connection=connection,
               state=source, created_at=at)
    # Bound stale entries if the router is repeatedly reconfigured.
    if len(states) > 512:
        snapshot.states = dict(sorted(states.items(), key=lambda pair: pair[1][1])[-512:])
    snapshot.save(update_fields=["states"])
    return emitted


@transaction.atomic
def save_check(connection, current, fields, previous):
    """Keep the original conditional update; rejected or stale checks emit nothing."""
    if "interfaces_at" in fields:
        from django.db.models import Q
        current = current.filter(Q(interfaces_at__isnull=True) | Q(interfaces_at__lte=fields["interfaces_at"]))
    updated = current.update(**fields)
    if updated and "interfaces_data" in fields and fields.get("status") == Connection.Status.ONLINE:
        observe(connection, inventory(fields["interfaces_data"]), fields["interfaces_at"],
                previous=previous, source="rci")
    return updated
