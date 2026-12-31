"""Reconcile one scoped Syslog destination per AmneziaWG peer."""
from copy import deepcopy
from datetime import timedelta
from ipaddress import IPv4Address

from django.db.models import Q
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from .management.commands.interface_syslog import PORT, baseline, current, servers
from .models import WireGuardPeer
from .notifications import record
from .wg_acl import FirewallError, RouterRCI
from .wg_firewall import peer_lock
from .wg_onboarding import LoginBusy, login_lock
from .wireguard import HubError, network, slot


def destination():
    return f"{network()[1]}:{PORT}"


def device(ip):
    index = slot(ip)
    return f"kwg-lan-{index}" if index else "wg-panel"


def destinations(config):
    """Normalize known Keenetic shapes. Unknown shapes must never trigger writes."""
    if config in (None, {}, []):
        return set()
    if isinstance(config, list):
        return set().union(*(destinations(entry) for entry in config))
    if isinstance(config, dict):
        if "address" in config:
            addr = config["address"]
            return destinations(f"{addr}:{config['port']}" if "port" in config else addr)
        result = set()
        for addr, value in config.items():
            if isinstance(value, dict):
                if "port" in value:
                    addr = f"{addr}:{value['port']}"
            elif isinstance(value, (str, int)) and not isinstance(value, bool):
                addr = f"{addr}:{value}"
            else:
                raise ValueError
            result.update(destinations(addr))
        return result
    host, _, port = str(config).partition(":")
    port = int(port or 514)
    if not 0 < port <= 65535:
        raise ValueError
    return {f"{IPv4Address(host)}:{port}"}


@sensitive_variables()
def persist(api, target, enabled):
    """Save only when the sole difference from startup is our destination."""
    try:
        running = api.request("show/rc")
        startup = api.request("show/sc")
        sets = []
        trees = []
        for config in (running, startup):
            tree = deepcopy(config)
            if not tree.get("interface") or not tree.get("ip") or not tree.get("system"):
                return False
            log = tree["system"].get("log", {})
            sets.append(destinations(log.pop("server", None)))
            if not log:
                tree["system"].pop("log", None)
            trees.append(tree)
        if (target in sets[0]) != enabled:
            return False
        if sets[0] == sets[1]:
            return True
        if trees[0] != trees[1] or sets[0] ^ sets[1] != {target}:
            return False
        if api.request("show/rc") != running or api.request("show/sc") != startup:
            return False
        api.exchange("", {"system": {"configuration": {"save": {}}}})
        saved = api.request("show/sc/system")
        return bool(saved) and destinations(saved.get("log", {}).get("server")) == sets[0]
    except Exception:
        # Some firmware versions deny startup reads or save asynchronously.
        return False


def status(peer, state, **fields):
    WireGuardPeer.objects.filter(pk=peer.pk, public=peer.public).update(
        syslog_state=state, syslog_checked_at=timezone.now(), **fields)


def remove_destination(peer):
    """Under peer_lock, before removing RCI, ACLs or the hub peer."""
    if not peer.syslog_target:
        return
    target = destination()
    if peer.syslog_target != target:
        raise FirewallError("Адрес хаба изменился. Проверьте прежний сервер Syslog.")
    api = RouterRCI(peer, purpose="Отключение Syslog")
    before = destinations(servers(api))
    if target in before:
        api.request("", "no system log server " + target)
        if destinations(servers(api)) != before - {target}:
            raise FirewallError("Роутер не подтвердил отключение Syslog.")
    if not persist(api, target, False):
        record(peer.router.owner_id, "warning",
               f"«{peer.router.name}» · Пересылка отключена. Проверьте сохранённую конфигурацию "
               f"Syslog на роутере перед перезагрузкой ({target}).")
    WireGuardPeer.objects.filter(pk=peer.pk, public=peer.public, syslog_target=target).update(
        syslog_state="", syslog_checked_at=None, syslog_target="", syslog_received_at=None)
    peer.syslog_target = ""


def configure(peer):
    target = destination()
    if peer.syslog_target and peer.syslog_target != target:
        raise FirewallError("Изменился адрес хаба.")
    api = RouterRCI(peer, purpose="Мониторинг интерфейсов")
    before = destinations(servers(api))
    if target in before and not peer.syslog_target:
        # A manually added identical destination can be used, never removed.
        status(peer, "manual")
        return
    if target not in before:
        baseline(peer, api)
        if not current(peer) or not WireGuardPeer.objects.filter(
                pk=peer.pk, public=peer.public, router__owner__syslog_enabled=True, deleting=False,
                syslog_target=peer.syslog_target).update(syslog_target=target, syslog_state="pending"):
            return
        peer.syslog_target = target
        api.request("", "system log server " + target)
        if destinations(servers(api)) != before | {target}:
            raise FirewallError("Роутер не подтвердил адрес Syslog.")
    if target in before and peer.syslog_state == "active":
        status(peer, "active")
        return
    status(peer, "active" if persist(api, target, True) else "volatile")


def peers():
    return WireGuardPeer.objects.select_related("router__owner", "router__wireguardlease", "rci").filter(
        enabled=True, registered=True, deleting=False, router__wireguardlease__isnull=False,
        router__wireguardlease__released_at=None, rci__isnull=False)


def reconcile(bound, stopping=lambda: False):
    """Locally check for new clients and toggles. No per-packet RCI requests."""
    now = timezone.now()
    candidates = peers().filter(Q(router__owner__syslog_enabled=True) | ~Q(syslog_target=""))
    due = (Q(syslog_checked_at__isnull=True) | Q(syslog_state="bind")
           | Q(syslog_checked_at__lte=now - timedelta(hours=3))
           | Q(syslog_state="error", syslog_checked_at__lte=now - timedelta(minutes=15))
           | (Q(router__owner__syslog_enabled=False) & ~Q(syslog_state="error")))
    for peer in candidates.filter(due):
        if stopping():
            break
        wanted = peer.router.owner.syslog_enabled
        if (peer.rci.router_id != peer.router_id or peer.rci.wg_tls_pin == "pending"
                or peer.tunnel[0] != "online"):
            continue
        if wanted and (peer.rci.status != "online" or not peer.rci.interfaces_at):
            continue
        try:
            if wanted and (device(peer.ip), peer.ip) not in bound:
                if peer.syslog_state != "bind":
                    status(peer, "bind")
                continue
            with login_lock(peer.pk), peer_lock(peer.ip):
                if not current(peer) or not WireGuardPeer.objects.filter(
                        pk=peer.pk, router__owner__syslog_enabled=wanted, syslog_target=peer.syslog_target,
                        syslog_checked_at=peer.syslog_checked_at).exists():
                    continue
                try:
                    if wanted:
                        configure(peer)
                    else:
                        remove_destination(peer)
                except Exception:
                    status(peer, "error")
        except HubError:
            status(peer, "error")
        except (LoginBusy, FirewallError):
            continue


def cleanup(peer):
    """Best effort before a confirmed removal. A lost tunnel must not prevent revocation."""
    if not peer.syslog_target:
        return
    try:
        if peer.tunnel[0] != "online":
            raise FirewallError("Туннель недоступен.")
        with login_lock(peer.pk):
            remove_destination(peer)
    except Exception:
        record(peer.router.owner_id, "warning",
               f"«{peer.router.name}» · Не удалось подтвердить отключение Syslog. "
               f"Удалите адрес {peer.syslog_target} на роутере вручную.")


def overview(user):
    items = []
    configured = 0
    states = {"active": "Настроено", "manual": "Настроено вручную",
              "volatile": "Включено · сохранение не подтверждено",
              "error": "Проверьте права RCI и настройки Syslog", "bind": "Порт приёма занят"}
    for peer in WireGuardPeer.objects.filter(router__owner=user, deleting=False).select_related(
            "router", "rci").order_by("router__name"):
        if not user.syslog_enabled:
            if not peer.syslog_target:
                continue
            label = "Ожидает отключения"
        elif not hasattr(peer, "rci"):
            label = "Требуется доступ RCI"
        elif peer.tunnel[0] != "online":
            label = "Ожидает туннель"
        elif not peer.rci.interfaces_at or peer.rci.status != "online" or peer.rci.wg_tls_pin == "pending":
            label = "Ожидает проверки RCI"
        else:
            label = states.get(peer.syslog_state, "Ожидает настройки")
            configured += peer.syslog_state in ("active", "manual", "volatile")
        items.append((peer.router, label, peer.syslog_received_at))
    return {"items": items, "configured": configured}
