"""Reconcile opt-in permissions from the current applications, outside HTTP requests."""
import secrets
import socket
from contextlib import contextmanager
from ipaddress import IPv4Address

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from .models import ManagedPermit, WireGuardPeer
from .terminal_routes import active_targets
from .wg_acl import FirewallError, RouterACL, ensure, retire
from .wg_wan import protect
from .wg_removal import cleanup_profile
from .wireguard import HubError, network, synchronize


@contextmanager
def peer_lock(vpn):
    # Shared with the detached probe. Kernel releases the lock even after a crash.
    with socket.socket(socket.AF_UNIX) as lock:
        try:
            lock.bind(b"\0keen-wg-acl-probe-" + IPv4Address(vpn).packed)
        except OSError:
            raise FirewallError("Идёт проверка правил. Повторите действие через несколько секунд.") from None
        yield


def pending(peer):
    if peer.firewall_enabled or peer.permits.exists():
        WireGuardPeer.objects.filter(pk=peer.pk).update(
            firewall_checked_at=None, firewall_message="Изменения ожидают фоновой проверки.")


def reconcile(peer, *, opener=None):
    if not (peer.wan_guard and peer.firewall_enabled and not peer.deleting):
        return reconcile_apps(peer, opener=opener)
    if (peer.tunnel[0] != "online" or not hasattr(peer, "rci") or peer.rci.status != "online"
            or peer.rci.wg_tls_pin == "pending"):
        return "WAN IPv4 · Ожидается вход через AmneziaWG. " + reconcile_apps(peer, opener=opener)

    api = RouterACL(peer, opener=opener)
    apps = reconcile_apps(peer, api)
    try:
        wan = protect(api)
    except FirewallError as exc:
        wan = f"Защита не подтверждена. {exc}"
    except Exception:
        wan = "Защита не подтверждена. Проверьте доступ RCI к настройкам WAN и UPnP."
    return f"WAN IPv4 · {wan} {apps}"


def ensure_target(api, peer, source, ip, port, permit, *, before_bind=None):
    if not permit:
        label = "KPW" + secrets.token_hex(6).upper()
        permit = ManagedPermit(peer=peer, label=label, device=api.device,
                               source=source, destination=ip, port=port)
        if api.state.own(permit)[0]:
            raise FirewallError("Имя списка уже занято. Создание отменено.")
        # Commit intent before sending any command. The next cycle recovers
        # from a dropped connection or worker death at any stage.
        permit.save(force_insert=True)
    ensure(api, permit, before_bind=before_bind)


def app_targets(peer):
    if not peer.firewall_enabled or peer.deleting:
        return set()
    return {(ip or peer.ip, port) for ip, port in peer.apps.values_list("lan_ip", "port")}


def retained_targets(peer):
    # A worker may retain an existing terminal rule, never create one on its own.
    return active_targets(peer) if peer.firewall_enabled else set()


def reconcile_apps(peer, api=None, *, opener=None):
    if not peer.deleting and peer.firewall_enabled and not hasattr(peer, "rci") and not peer.permits.exists():
        return "Настройте RCI через AmneziaWG."
    desired = app_targets(peer)
    managed = {(p.destination, p.port): p for p in peer.permits.all()}
    if not managed and not desired:
        return "Нет приложений для настройки." if peer.firewall_enabled else "Управляемых правил нет."
    if not peer.enabled or not peer.registered:
        raise FirewallError("Туннель недоступен. Сверка и отзыв разрешений отложены.")
    if hasattr(peer, "rci") and peer.rci.wg_tls_pin == "pending":
        return "Ожидаем первого подключения к Keenetic по HTTPS через AmneziaWG."
    source = str(network()[1])
    api = api or RouterACL(peer, opener=opener)
    # Revocations precede new access. Never silently migrate to a different
    # source or tunnel. One tuple can be shared by HTTP and HTTPS.
    for key in sorted(managed.keys() - desired - retained_targets(peer)):
        retire(api, managed[key])
    notes = []
    for ip, port in sorted(desired):
        permit = managed.get((ip, port))
        if permit and permit.source != source:
            raise FirewallError("Адрес хаба изменился. Отключите управление и проверьте старые разрешения.")
        if not api.confirmed(ip, port):
            if permit:
                retire(api, permit)
            notes.append(f"{ip}:{port} — адрес или порт не подтверждён")
            continue
        existing = api.state.manual(source, ip, port, permit.label if permit else None)
        if existing:
            if permit:
                retire(api, permit)
            reason = "ручное правило" if existing == "manual" else "конфликт правил, пропущено"
            notes.append(f"{ip}:{port} — {reason}")
            continue
        ensure_target(api, peer, source, ip, port, permit)
    if not peer.firewall_enabled:
        return "Отзыв подтверждён. Управляемых правил нет."
    return " ".join([f"{api.device} · Привязано правил панели — {len(desired) - len(notes)}.", *notes])


def _revocation_due(peer):
    if peer.deleting:
        return True
    permissions = peer.permits.all()
    if not peer.firewall_enabled:
        return permissions.exists()
    desired = app_targets(peer) | retained_targets(peer)
    return any(key not in desired for key in permissions.values_list("destination", "port"))


def sync_firewalls(peer_id=None, *, due_before=None, queue_only=False, checked_session=None):
    ids = WireGuardPeer.objects.filter(
        Q(deleting=True) | Q(firewall_enabled=True) | Q(permits__isnull=False)).distinct()
    if peer_id is not None:
        ids = ids.filter(pk=peer_id)
    for pk, vpn in ids.values_list("pk", "router__wireguardlease__ip"):
        try:
            with peer_lock(vpn):
                peer = WireGuardPeer.objects.select_related("router__wireguardlease", "rci").filter(pk=pk).first()
                if not peer:
                    continue
                opener = None
                if checked_session is not None:
                    from .traffic import identity
                    signature, opener = checked_session
                    if peer.deleting or not hasattr(peer, "rci") or signature != identity(peer.rci):
                        continue
                elif due_before and peer.firewall_checked_at:
                    conflict = peer.firewall_message.startswith("Правило или привязка изменены.")
                    if peer.deleting and conflict and peer.firewall_checked_at > due_before:
                        from .notifications import progress
                        progress(peer, peer.firewall_message)
                        continue
                    if not _revocation_due(peer):
                        # For enrolled peers the RCI worker reconciles with the same cookies.
                        if peer.firewall_checked_at > due_before or (queue_only and peer.handshake and hasattr(peer, "rci")):
                            continue
                try:
                    if peer.deleting and peer.firewall_enabled:
                        # An in-flight setup must never reactivate a pending deletion.
                        WireGuardPeer.objects.filter(pk=pk).update(firewall_enabled=False)
                        peer.firewall_enabled = False
                    if peer.deleting and peer.syslog_target:
                        from .syslog_monitor import cleanup
                        cleanup(peer)
                    # Give the first RCI cleanup a chance, then let the scheduled
                    # worker finish a confirmed deletion if the tunnel is down.
                    if (queue_only and peer.deleting and peer.firewall_checked_at
                            and peer.tunnel[0] != "online" and peer.permits.exists()):
                        synchronize(peer.router, "delete-client", offline_key=peer.public)
                        continue
                    message = reconcile(peer, opener=opener) if opener is not None else reconcile(peer)
                    if peer.deleting:
                        # With a reachable router, remove its profile only after ACL verification.
                        cleanup_profile(peer)
                        synchronize(peer.router, "delete-client")
                        continue
                except (FirewallError, HubError) as exc:
                    message = str(exc)
                except Exception:
                    # Do not log tokens, router responses, key material or credentials.
                    message = "Сверка не завершена. Проверьте RCI, доступ и адрес приложения."
                with transaction.atomic():
                    updated = WireGuardPeer.objects.filter(pk=pk, deleting=peer.deleting).update(
                        firewall_checked_at=timezone.now(), firewall_message=message[:500])
                    if updated and peer.deleting:
                        from .notifications import progress
                        progress(peer, message[:500])
        except FirewallError:
            continue
