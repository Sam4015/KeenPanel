"""Grant a temporary, tunnel-only SSH rule under the regular per-router ACL lock."""
from django.conf import settings
from django.db import close_old_connections

from . import notifications, terminal
from .models import WireGuardPeer
from .wg_acl import FirewallError, RouterACL, retire
from .wg_firewall import app_targets, ensure_target, peer_lock, retained_targets
from .wg_onboarding import LoginBusy, login_lock
from .wireguard import HubError, network, synchronize


def custom_route(grant):
    return grant.address not in (grant.peer.ip, settings.WG_LAN_IP)


def prepare(grant):
    try:
        if custom_route(grant):
            synchronize()
        if not grant.peer.firewall_enabled:
            return
        with login_lock(grant.peer_id), peer_lock(grant.peer.ip):
            def validate():
                fresh = terminal.checked(pk=grant.pk, redeemed=True)
                if not fresh.peer.firewall_enabled or fresh.binding != grant.binding or fresh.port != grant.port:
                    raise terminal.Denied
                return fresh.peer

            peer = validate()
            if not hasattr(peer, "rci") or peer.rci.wg_tls_pin == "pending":
                raise FirewallError("Подтвердите доступ RCI в карточке клиента для настройки SSH.")
            ip, port = grant.address, grant.port
            source = str(network()[1])
            api = RouterACL(peer)
            if not api.confirmed(ip, port):
                raise FirewallError(f"Роутер не подтвердил адрес {ip}. Обновите данные клиента.")
            permit = peer.permits.filter(destination=ip, port=port).first()
            if permit and permit.source != source:
                raise FirewallError("Изменился адрес хаба. Проверьте правила AmneziaWG.")
            existing = api.state.manual(source, ip, port, permit.label if permit else None)
            if existing == "manual":
                return
            if existing:
                raise FirewallError(f"Есть пересекающееся правило для {ip}:{port}. Настройки не изменены.")
            validate()
            ensure_target(api, peer, source, ip, port, permit, before_bind=validate)
    except (FirewallError, HubError, LoginBusy, terminal.Denied):
        raise
    except Exception:
        raise FirewallError("Не удалось проверить доступ через RCI. Проверьте связь с роутером и права на правила.") from None
    finally:
        close_old_connections()


def revoke(grant):
    # The periodic firewall worker also retires orphaned permits after a crash.
    key = grant.address, grant.port
    if not grant.peer.firewall_enabled or not grant.peer.permits.filter(destination=key[0], port=key[1]).exists():
        return
    with login_lock(grant.peer_id), peer_lock(grant.peer.ip):
        peer = WireGuardPeer.objects.select_related("router__wireguardlease", "rci").filter(
            pk=grant.peer_id, public=grant.peer.public, router__owner_id=grant.peer.router.owner_id).first()
        if not peer or peer.ip != grant.peer.ip or key in app_targets(peer) or key in retained_targets(peer):
            return
        permit = peer.permits.filter(destination=key[0], port=key[1]).first()
        if permit:
            retire(RouterACL(peer), permit)


def close(grant):
    try:
        terminal.release(grant.pk)
        try:
            revoke(grant)
        except Exception:
            router = grant.peer.router
            notifications.record(router.owner_id, "warning",
                                 f"«{router.name}» · Не подтверждён отзыв правила SSH для {grant.address}:{grant.port}. "
                                 "Панель повторит проверку.")
        finally:
            if custom_route(grant):
                try:
                    synchronize()
                except HubError:
                    pass  # The regular hub refresh retries this independently.
    finally:
        close_old_connections()
