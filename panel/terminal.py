"""Entware profiles and the single-use browser-to-gateway handoff."""
import hashlib
import re
import secrets
import uuid
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import HASH_SESSION_KEY, SESSION_KEY
from django.db import close_old_connections, connection, transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from . import notifications, wg_origins, wg_views
from .models import ProxyOrigin, TerminalGrant, TerminalProfile, WireGuardPeer
from .secrets import encrypt_secret
from .terminal_routes import binding, destination, home
from .wireguard import HubError, slot

PATH = "/.keen-terminal"
ORIGIN_KEY = hashlib.sha256(b"KeenPanel dedicated terminal WSS v1").hexdigest()
SESSION_LIMIT = 6


def eligible(peer):
    lease = getattr(peer.router, "wireguardlease", None)
    if not (settings.WG_ENDPOINT and lease and not lease.released_at and peer.enabled
            and peer.registered and not peer.deleting):
        return False
    try:
        slot(lease.ip)
    except (HubError, ValueError):
        return False
    return True


def peers(user):
    return WireGuardPeer.objects.filter(router__owner=user, deleting=False).select_related(
        "router__wireguardlease", "terminal_profile", "rci")


def stored_id(peer):
    # An obsolete profile can be deleted or replaced, never reused for a different endpoint.
    return getattr(getattr(peer, "terminal_profile", None), "pk", None)


def current_profile(peer):
    profile = getattr(peer, "terminal_profile", None)
    if profile and hasattr(peer.router, "wireguardlease") and destination(peer, profile.binding):
        return profile


@never_cache
@require_GET
def index(request):
    clients = []
    for peer in peers(request.user).order_by("router__name"):
        profile = current_profile(peer)
        ready = eligible(peer)
        lan = home(peer) if ready else ""
        reason = ""
        if not ready:
            reason = "Туннель недоступен"
        elif not settings.WG_LAN_SLOTS:
            reason = "На хабе не настроен доступ к локальным адресам."
        elif not lan:
            reason = "Локальный IP не подтверждён. Обновите данные в карточке клиента."
        clients.append(dict(id=peer.router_id, name=peer.router.name, address=lan, reason=reason,
                            automatic=peer.firewall_enabled, status=peer.tunnel[0], state=peer.tunnel[1],
                            username=profile.username if profile else "", port=profile.port if profile else None,
                            profile=stored_id(peer), renew=bool(stored_id(peer) and not profile)))
    error = ""
    if not wg_views.proxy_enabled():
        error = "Для терминала нужен настроенный HTTPS-шлюз приложений AmneziaWG."
    elif not request.is_secure() or request.get_host() != settings.WG_PANEL_HOST:
        error = "Откройте панель через https://" + settings.WG_PANEL_HOST
    return render(request, "panel/terminal.html", {"clients": clients, "gateway_error": error})


def error(message, status=400):
    return JsonResponse({"error": message}, status=status)


@never_cache
@require_POST
def issue(request, pk):
    if (not wg_views.proxy_enabled() or not request.is_secure()
            or request.get_host() != settings.WG_PANEL_HOST):
        return error("Откройте панель через её основной HTTPS-адрес.", 403)
    peer = get_object_or_404(peers(request.user), router_id=pk)
    if not eligible(peer):
        return error("Проверьте подключение AmneziaWG.", 409)
    address = home(peer)
    if not address:
        return error("Нет подтверждённого локального IP. Обновите данные клиента и проверьте настройки хаба.", 409)
    if request.POST.get("address", address) != address:
        return error("Локальный IP изменился. Обновите список клиентов.", 409)
    profile = current_profile(peer)
    saved = request.POST.get("mode") == "saved"
    if request.POST.get("profile", "") != str(stored_id(peer) or "") or (saved and not profile):
        return error("Данные входа изменились. Обновите список.", 409)
    if saved:
        username, port = profile.username, profile.port
    elif request.POST.get("mode") == "manual":
        username, port = request.POST.get("username", "").strip(), request.POST.get("port", "")
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", username):
            return error("Проверьте логин Entware.")
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            return error("Порт должен быть от 1 до 65535.")
        port = int(port)
    else:
        return error("Выберите способ входа.")
    now = timezone.now()
    TerminalGrant.objects.filter(expires__lte=now).delete()
    if TerminalGrant.objects.filter(peer__router__owner=request.user).count() >= SESSION_LIMIT:
        return error("Закройте один из сеансов или повторите через минуту.", 429)
    host = wg_origins.reserve_key(ORIGIN_KEY) if settings.WG_HTTP_ORIGINS else uuid.uuid4().hex
    if not host:
        return error("Готовится защищённый адрес терминала. Повторите через несколько минут.", 503)
    ticket = secrets.token_urlsafe(32)
    TerminalGrant.objects.create(
        peer=peer, binding=binding(peer, address), session_id=request.session.session_key, host_id=host,
        digest=hashlib.sha256(ticket.encode()).hexdigest(), expires=now + timedelta(seconds=45),
        profile_id_at_issue=stored_id(peer), username=username, port=port,
        saved=saved, remember=not saved and request.POST.get("remember") == "yes")
    return JsonResponse({"url": f"wss://{host}.{settings.WG_PROXY_DOMAIN}{PATH}", "ticket": ticket, "address": address})


@never_cache
@require_POST
@transaction.atomic
def forget(request, pk):
    peer = get_object_or_404(peers(request.user), router_id=pk)
    profile = getattr(peer, "terminal_profile", None)
    if not profile or str(profile.pk) != request.POST.get("profile"):
        return error("Данные входа изменились. Обновите список.", 409)
    peer.terminal_grants.all().delete()
    profile.delete()
    return JsonResponse({"deleted": True})


class Denied(Exception):
    pass


def checked(**filters):
    if not connection.in_atomic_block:
        close_old_connections()
    now = timezone.now()
    grant = TerminalGrant.objects.select_related(
        "session", "peer__router__owner", "peer__router__wireguardlease", "peer__terminal_profile", "peer__rci"
    ).filter(expires__gt=now, session__expire_date__gt=now, **filters).first()
    if not grant or not eligible(grant.peer):
        raise Denied
    grant.address = destination(grant.peer, grant.binding)
    if not grant.address:
        raise Denied
    owner = grant.peer.router.owner
    data = grant.session.get_decoded()
    if (not owner.is_active or owner.must_change_password or data.get(SESSION_KEY) != str(owner.pk)
            or not secrets.compare_digest(data.get(HASH_SESSION_KEY, ""), owner.get_session_auth_hash())
            or grant.profile_id_at_issue != stored_id(grant.peer)
            or (grant.saved and not current_profile(grant.peer))):
        raise Denied
    return grant


def redeem(host, ticket):
    if not isinstance(ticket, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", ticket):
        raise Denied
    if settings.WG_HTTP_ORIGINS and not ProxyOrigin.objects.filter(pk=host, target=ORIGIN_KEY).exists():
        raise Denied
    grant = checked(host_id=host, digest=hashlib.sha256(ticket.encode()).hexdigest(), redeemed=False)
    now = timezone.now()
    if not TerminalGrant.objects.filter(pk=grant.pk, redeemed=False, expires__gt=now).update(
            redeemed=True, expires=now + timedelta(minutes=3)):
        raise Denied
    return grant


def keep_alive(grant_id):
    # A gateway crash must not keep an abandoned firewall exception for hours.
    grant = checked(pk=grant_id, redeemed=True)
    now = timezone.now()
    if grant.expires < now + timedelta(minutes=2):
        TerminalGrant.objects.filter(pk=grant_id, expires__gt=now).update(expires=now + timedelta(minutes=3))


def authenticated(grant_id, fingerprint, password):
    # Revalidate after the remote handshake. Concurrent forget/rotation wins.
    close_old_connections()
    with transaction.atomic():
        grant = checked(pk=grant_id, redeemed=True)
        if grant.remember:
            grant.peer.terminal_grants.exclude(pk=grant_id).delete()
            TerminalProfile.objects.filter(peer=grant.peer).delete()
            profile = TerminalProfile.objects.create(
                peer=grant.peer, binding=grant.binding, port=grant.port, username=grant.username,
                encrypted_password=encrypt_secret(password), fingerprint=fingerprint)
            grant.profile_id_at_issue = profile.pk
            grant.save(update_fields=["profile_id_at_issue"])
    notifications.login(grant.peer.router, "Терминал SSH · Entware")
    return grant.profile_id_at_issue


def release(grant_id):
    TerminalGrant.objects.filter(pk=grant_id).delete()
    close_old_connections()
