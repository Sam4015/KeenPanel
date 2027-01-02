"""Dedicated HTTPS vhosts behind a loopback-only TLS terminator, never Django paths."""
import asyncio
import errno
import socket
import ssl
import hashlib
import json
import re
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from http.cookies import SimpleCookie, CookieError
from urllib.parse import urljoin, urlsplit

from aiohttp import Fingerprint, TraceConfig, ClientError, ClientSession, ClientTimeout, DummyCookieJar, TCPConnector, WSMsgType, web
from aiohttp.abc import AbstractResolver
from asgiref.sync import sync_to_async
from django.conf import settings
from django.contrib.auth import HASH_SESSION_KEY, SESSION_KEY
from django.db import close_old_connections
from django.utils import timezone
from yarl import URL

from . import terminal, terminal_gateway
from .models import ProxyGrant, ProxyOrigin
from .wg_origins import target_key
from .secrets import encrypt_secret
from .wg_auth import (SESSION_MODES, LoginError, Mode, credentials, login, reference_valid, session_cookies,
                      update_cookies, upstream_headers)
from .wg_transport import ROUTER_MODES, app_target, device_socket, fingerprint
from .wireguard import HubError
from .wg_views import proxy_enabled

IDLE = web.AppKey("idle_upstreams", dict)
MAX_IDLE = 32
AUTH = "__Host-keen"
APP = "__Host-up-"
ENTRY = "/.keen-entry"
MAX_BODY = 16 * 1024 * 1024
REQUEST_HEADERS = ("Accept", "Accept-Language", "Authorization", "Content-Type", "Range",
                   "X-Requested-With", "X-NDMA-TKN", "X-CSRF", "X-CSRFToken", "X-CSRF-Token", "If-Match")
RESPONSE_HEADERS = ("Content-Type", "Content-Disposition", "Content-Range", "Content-Encoding",
                    "Accept-Ranges", "ETag", "WWW-Authenticate", "X-NDM-Realm", "X-NDM-Challenge", "X-Detail")
SECURITY = {"Cache-Control": "private, no-store", "Referrer-Policy": "same-origin",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; "
                                       "connect-src 'self'; object-src 'none'",
            "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"}


@dataclass(frozen=True)
class Route:
    origin: str
    upstream: str
    mode: str = Mode.MANUAL
    host_id: str = ""
    auth: tuple | dict | None = field(default=None, repr=False, compare=False)
    peer_ip: str = ""
    pin: str = ""


def router_pin(app):
    return app.peer.rci.wg_tls_pin if app.login_mode in ROUTER_MODES else ""


@sync_to_async
def authorize(host_id, token, issue=None):
    close_old_connections()
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return None
    now = timezone.now()
    grant = ProxyGrant.objects.select_related(
        "app__peer__router__owner", "app__peer__router__wireguardlease", "session").filter(
        expires__gt=now, redeemed=issue is None, session__expire_date__gt=now,
        digest=hashlib.sha256(token.encode()).hexdigest()).first()
    if grant is None or grant.app.peer.deleting:
        return None
    grant_id = grant.host_id.hex
    if settings.WG_HTTP_ORIGINS:
        if not ProxyOrigin.objects.filter(pk=host_id, target=target_key(grant.app)).exists():
            return None
    elif grant_id != host_id:
        return None
    owner = grant.app.peer.router.owner
    session = grant.session.get_decoded()
    if (not owner.is_active or owner.must_change_password or session.get(SESSION_KEY) != str(owner.pk)
            or not secrets.compare_digest(session.get(HASH_SESSION_KEY, ""), owner.get_session_auth_hash())):
        return None
    try:
        upstream = app_target(grant.app)
    except OSError:
        return None
    if grant.app.uses_router_password and not reference_valid(grant.app):
        raise LoginError()
    if issue is not None:
        if not ProxyGrant.objects.filter(pk=grant.pk, redeemed=False).update(
                redeemed=True, expires=now + timedelta(minutes=15),
                digest=hashlib.sha256(issue.encode()).hexdigest()):
            return None
    mode = grant.app.login_mode
    if mode == Mode.ROUTER:
        mode = Mode.MANUAL
    auth = None
    if mode == Mode.BASIC or (mode in SESSION_MODES and issue is not None):
        auth = credentials(grant.app)
    elif mode in SESSION_MODES:
        auth = session_cookies(grant_id, grant.encrypted_session, web=mode == Mode.WEB)
        if auth == "basic":
            mode, auth = Mode.BASIC, credentials(grant.app)
        elif auth == "manual":
            mode, auth = Mode.MANUAL, None
    elif mode != Mode.MANUAL:
        raise LoginError()
    return Route(f"https://{host_id}.{settings.WG_PROXY_DOMAIN}", upstream, mode, grant_id, auth,
                 grant.app.peer.ip, router_pin(grant.app))


@sync_to_async
def save_session(host_id, values):
    close_old_connections()
    sealed = encrypt_secret(json.dumps([host_id, values]))
    if not ProxyGrant.objects.filter(host_id=host_id, redeemed=True, expires__gt=timezone.now()).update(
            encrypted_session=sealed):
        raise web.HTTPForbidden()
    from .notifications import login as log_entry
    grant = ProxyGrant.objects.select_related("app__peer__router").filter(host_id=host_id).first()
    if grant and grant.app.login_mode == Mode.ROUTER_AUTO:
        log_entry(grant.app.peer.router, "Открытие веб-интерфейса из панели")


class PeerResolver(AbstractResolver):
    """Use the certificate name for TLS and Host, always dial the numeric AmneziaWG IP."""
    def __init__(self, peer_ip):
        self.peer_ip = peer_ip

    async def resolve(self, host, port=0, family=socket.AF_INET):
        return [dict(hostname=host, host=self.peer_ip, port=port, family=socket.AF_INET,
                     proto=socket.IPPROTO_TCP, flags=socket.AI_NUMERICHOST)]

    async def close(self):
        pass


class RouterFingerprint(Fingerprint):
    def check(self, transport):
        tls = transport.get_extra_info("ssl_object")
        # Only one destination is allowed. Stop here rather than letting
        # the connector try another resolved address after a mismatch.
        try:
            if not tls or not secrets.compare_digest(
                    fingerprint(tls.getpeercert(binary_form=True)), self.fingerprint.hex()):
                raise ssl.SSLCertVerificationError("AmneziaWG certificate changed")
        except Exception:
            transport.close()
            raise


def client(peer_ip, pin=""):
    async def reject_redirect(*args):
        raise OSError("Upstream redirect")

    trace = TraceConfig()
    trace.on_request_redirect.append(reject_redirect)
    def connect(_):
        return device_socket(peer_ip) if settings.WG_LAN_SLOTS else device_socket()

    options = {"ssl": RouterFingerprint(bytes.fromhex(pin))} if pin else {}
    connector = TCPConnector(socket_factory=connect, use_dns_cache=False, resolver=PeerResolver(peer_ip),
                             keepalive_timeout=5, **options)
    return ClientSession(connector=connector, trace_configs=[trace], cookie_jar=DummyCookieJar(), auto_decompress=False,
                         timeout=ClientTimeout(total=60, sock_connect=6), trust_env=False)


@asynccontextmanager
async def page_client(request, route):
    """Reuse only an idle transport from this grant, never cookies or authorization."""
    idle = request.app[IDLE]
    key = (route.host_id, route.peer_ip, route.upstream, route.pin)
    # A login always starts fresh. Only safe reads may borrow a connection.
    read_only = request.method in ("GET", "HEAD")
    upstream = idle.pop(key, None) if read_only else None
    if upstream is None:
        upstream = client(route.peer_ip, route.pin)
    try:
        yield upstream
    except BaseException:
        await upstream.close()
        raise
    # Parallel requests do not queue or share in-flight connections.
    if key in idle or not (read_only or request.raw_path == ENTRY):
        await upstream.close()
    else:
        idle[key] = upstream
        if len(idle) > MAX_IDLE:
            await idle.pop(next(iter(idle))).close()


async def close_clients(app):
    idle = app[IDLE]
    await asyncio.gather(*(upstream.close() for upstream in idle.values()))
    idle.clear()


@dataclass(frozen=True)
class ProbeResult:
    online: bool
    message: str = ""

    def __bool__(self):
        return self.online


def unreachable_app(app):
    if app.peer.firewall_enabled and app.login_mode not in ROUTER_MODES:
        rci = getattr(app.peer, "rci", None)
        if not rci or rci.wg_tls_pin == "pending":
            return "Нет ответа за 6 секунд. Панель сможет настроить правило приложения после подключения RCI."
        if app.peer.firewall_checked_at is None:
            return "Нет ответа за 6 секунд. Настройка правил ещё не завершена."
    return "Нет ответа за 6 секунд. Проверьте туннель и правила доступа."


async def probe(app):
    """Check reachability without sending credentials or following redirects."""
    if not app.peer.enabled:
        return ProbeResult(False, "AmneziaWG отключён.")
    if not app.peer.registered:
        return ProbeResult(False, "Подключение не зарегистрировано на хабе.")
    try:
        url = await sync_to_async(app_target)(app)
    except (OSError, ValueError, HubError):
        return ProbeResult(False, "Проверьте адрес приложения, порт и настройки хаба.")
    try:
        async with client(app.peer.ip, router_pin(app)) as upstream:
            async with upstream.get(url, allow_redirects=False, timeout=6) as result:
                code = result.status
                if code == 401:
                    return ProbeResult(True, "HTTP 401 · Требуется авторизация.")
                if code == 403:
                    return ProbeResult(True, "HTTP 403 · Доступ без авторизации ограничен.")
                if code >= 400:
                    return ProbeResult(False, f"Приложение вернуло HTTP {code}.")
                return ProbeResult(True)
    except asyncio.TimeoutError:
        return ProbeResult(False, await sync_to_async(unreachable_app)(app))
    except ssl.SSLCertVerificationError:
        return ProbeResult(False, "Не удалось проверить сертификат HTTPS для этого адреса.")
    except ssl.SSLError:
        return ProbeResult(False, "Ошибка TLS. Проверьте протокол и порт.")
    except OSError as exc:
        if exc.errno == errno.ECONNREFUSED:
            return ProbeResult(False, "Соединение отклонено. Проверьте порт приложения.")
        if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENODEV, errno.EADDRNOTAVAIL):
            return ProbeResult(False, "Адрес недоступен через AmneziaWG. Проверьте маршрут.")
        return ProbeResult(False, "Ошибка соединения через AmneziaWG.")
    except ClientError:
        return ProbeResult(False, "Не удалось получить ответ HTTP. Проверьте протокол и порт.")


def safe_location(route, path, value):
    if any(ord(c) < 33 or c == "\\" for c in value) or value.startswith("//"):
        raise web.HTTPBadGateway()
    dest = urlsplit(urljoin(route.upstream + path, value))
    base = urlsplit(route.upstream)
    if (dest.scheme != base.scheme or dest.hostname != base.hostname or dest.username is not None
            or (dest.port or (443 if dest.scheme == "https" else 80)) != base.port):
        raise web.HTTPBadGateway()
    return route.origin + dest._replace(scheme="", netloc="").geturl()


def cookie_prefix(route):
    return APP + route.host_id + "-" if settings.WG_HTTP_ORIGINS else APP


def app_headers(request, route):
    headers = {k: request.headers[k] for k in REQUEST_HEADERS if k in request.headers}
    if "Origin" in request.headers:
        headers["Origin"] = route.upstream.removesuffix(":443") if route.upstream.startswith("https://") else route.upstream
    if "Referer" in request.headers:
        headers["Referer"] = route.upstream + "/"
    if route.mode == Mode.MANUAL:
        cookies = SimpleCookie()
        prefix = cookie_prefix(route)
        for name, value in request.cookies.items():
            if name.startswith(prefix) and len(name) > len(prefix):
                cookies[name[len(prefix):]] = value
        if cookies:
            headers["Cookie"] = cookies.output(header="", sep=";").strip()
    else:
        upstream_headers(route.mode, route.auth, headers)
    return headers


def set_cookies(response, upstream, prefix):
    for line in upstream.headers.getall("Set-Cookie", []):
        cookies = SimpleCookie()
        cookies.load(line)
        for key, morsel in cookies.items():
            safe = SimpleCookie()
            safe[prefix + key] = morsel.value
            out = safe[prefix + key]
            out.update({"secure": True, "httponly": True, "samesite": "Strict", "path": "/"})
            for attr in ("max-age", "expires"):
                if morsel[attr]:
                    out[attr] = morsel[attr]
            response.headers.add("Set-Cookie", out.OutputString())


async def exchange(request, route, path, headers):
    body = await request.read()
    async with page_client(request, route) as upstream:
        async with upstream.request(request.method, URL(route.upstream + path, encoded=True),
                                    headers=headers, data=body or None, allow_redirects=False) as result:
            if result.status == 101:
                raise web.HTTPBadGateway()
            if route.mode == Mode.BASIC and result.status == 401:
                raise LoginError()
            out = {k: result.headers[k] for k in RESPONSE_HEADERS if k in result.headers}
            if "Location" in result.headers:
                out["Location"] = safe_location(route, path, result.headers["Location"])
            # Some browsers require an explicit WebSocket origin in addition to self.
            policy = SECURITY["Content-Security-Policy"].replace(
                "connect-src 'self'", "connect-src 'self' " + route.origin.replace("https:", "wss:"))
            response = web.StreamResponse(status=result.status, headers={**out, **SECURITY,
                                          "Content-Security-Policy": policy})
            if route.mode in SESSION_MODES:
                values = route.auth.copy()
                update_cookies(result, values, response, route.mode)
                if values != route.auth:
                    await save_session(route.host_id, values)
            elif route.mode == Mode.MANUAL:
                set_cookies(response, result, cookie_prefix(route))
            await response.prepare(request)
            async for chunk in result.content.iter_chunked(65536):
                await response.write(chunk)
            return response


async def pump(source, dest):
    async for msg in source:
        if msg.type == WSMsgType.TEXT:
            await dest.send_str(msg.data)
        elif msg.type == WSMsgType.BINARY:
            await dest.send_bytes(msg.data)
        else:
            break


async def monitor(host_id, token, route):
    while True:
        await asyncio.sleep(5)
        if await authorize(host_id, token) != route:
            return


async def websocket(request, route, path, headers, host_id, token):
    protocols = [s.strip() for s in request.headers.get("Sec-WebSocket-Protocol", "").split(",") if s.strip()]
    async with client(route.peer_ip, route.pin) as upstream:
        # aiohttp ws_connect follows redirects by default. Abort before it can
        # make a second request, including redirects to another numeric host.
        async with upstream.ws_connect(URL(route.upstream + path, encoded=True),
                                       headers=headers, protocols=protocols, heartbeat=30) as remote:
            browser = web.WebSocketResponse(protocols=[remote.protocol] if remote.protocol else [], heartbeat=30)
            await browser.prepare(request)
            tasks = [asyncio.create_task(coro) for coro in (
                pump(remote, browser), pump(browser, remote), monitor(host_id, token, route))]
            try:
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await browser.close()
            return browser


async def entry(request, host_id):
    if (request.method != "POST" or request.headers.get("Origin") != "https://" + settings.WG_PANEL_HOST
            or request.content_type != "application/x-www-form-urlencoded"):
        raise web.HTTPForbidden()
    token = secrets.token_urlsafe(32)
    form = await request.post()
    route = await authorize(host_id, form.get("ticket", ""), token)
    if not route:
        raise web.HTTPForbidden()
    # A 303 would keep the panel's cross-origin navigation context. Start
    # the GET on the app origin so Strict cookies and Sec-Fetch-Site work
    # even on a separate proxy domain. Never render a clickable interstitial.
    background = "#101b2c" if form.get("theme") == "dark" else "#f2f6fb"
    response = web.Response(
        text=('<!doctype html><html lang="ru"><head><meta charset="utf-8">'
              '<meta name="viewport" content="width=device-width,initial-scale=1">'
              '<title>Подключение</title>'
              f'<style>html{{background:{background}}}'
              'progress{display:block;width:100%;height:4px;accent-color:#1476c9}body{margin:0}</style>'
              '<script>location.replace("/")</script>'
              '<noscript><meta http-equiv="refresh" content="0;url=/"></noscript>'
              '</head><body><progress aria-label="Подключение"></progress></body></html>'),
        content_type="text/html", headers=SECURITY,
    )
    if route.mode in SESSION_MODES:
        async with page_client(request, route) as upstream:
            values = await login(upstream, route, response)
            await save_session(route.host_id, values)
    if settings.WG_HTTP_ORIGINS:
        response.headers["Clear-Site-Data"] = '"cache", "storage"'
        for name in request.cookies:
            if name.startswith(APP):
                response.set_cookie(name, "", max_age=0, secure=True, httponly=True, path="/")
    response.set_cookie(AUTH, token, secure=True, httponly=True, samesite="Strict", max_age=900, path="/")
    return response


async def gateway(request):
    try:
        return await dispatch(request)
    except web.HTTPForbidden:
        # Only local rejections reach this handler. Responses from the app
        # (including upstream 403s) are streamed unchanged by exchange().
        message = ("Прокси не принял одноразовый вход. Вернитесь в карточку клиента и нажмите «Открыть» один раз."
                   if request.raw_path == ENTRY else
                   "Прокси отклонил запрос. Откройте приложение заново из карточки клиента и разрешите cookie.")
        return web.Response(status=403, headers=SECURITY, text=message)
    except ssl.SSLCertVerificationError:
        return web.Response(status=502, headers=SECURITY, text=(
            "Сертификат HTTPS не прошёл проверку. Проверьте доступ к роутеру в карточке клиента."
        ))
    except LoginError as error:
        return web.Response(status=502, headers=SECURITY, text=error.hint or (
            "Не удалось войти в приложение. Проверьте способ входа, логин и пароль в карточке роутера."
        ))
    except asyncio.TimeoutError:
        return web.Response(status=502, headers=SECURITY, text=(
            "Приложение не ответило вовремя. Проверьте его адрес и порт, а также раздел "
            "«AmneziaWG → Межсетевой экран» в карточке клиента."
        ))
    except (ClientError, OSError, ValueError, CookieError):
        return web.Response(status=502, headers=SECURITY,
                            text="Нет ответа от приложения. Проверьте подключение, протокол и порт.")


async def dispatch(request):
    host = request.headers.get("Host", "")
    match = re.fullmatch(r"([0-9a-f]{32})\." + re.escape(settings.WG_PROXY_DOMAIN), host)
    if (not match or not proxy_enabled() or request.headers.getall("X-Forwarded-Proto", []) != ["https"]
            or len(request.headers.getall("Host", [])) != 1 or len(request.headers.getall("Origin", [])) > 1):
        raise web.HTTPForbidden()
    # An app must never be able to intercept a later ticket navigation.
    if settings.WG_HTTP_ORIGINS and (
            "Service-Worker" in request.headers or request.headers.get("Sec-Fetch-Dest") == "serviceworker"):
        raise web.HTTPForbidden()
    host_id = match[1]
    path = request.raw_path
    if path == terminal.PATH:
        return await terminal_gateway.connect(request, host_id)
    if path == ENTRY:
        return await entry(request, host_id)
    if (not path.startswith("/") or path.startswith("//") or "\\" in path
            or request.method not in {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}):
        raise web.HTTPBadRequest()
    token = request.cookies.get(AUTH, "")
    route = await authorize(host_id, token)
    if not route:
        raise web.HTTPForbidden()
    upgrade = request.headers.get("Upgrade", "").lower() == "websocket"
    origin = request.headers.get("Origin")
    if ((origin is not None or upgrade or request.method not in ("GET", "HEAD")) and origin != route.origin
            or request.headers.get("Sec-Fetch-Site", "same-origin") not in {"none", "same-origin"}):
        raise web.HTTPForbidden()
    headers = app_headers(request, route)
    if upgrade:
        return await websocket(request, route, path, headers, host_id, token)
    return await exchange(request, route, path, headers)


def application():
    app = web.Application(client_max_size=MAX_BODY, handler_args={"auto_decompress": False})
    app[IDLE] = {}
    app.on_cleanup.append(close_clients)
    app.router.add_route("*", "/{tail:.*}", gateway)
    return app
