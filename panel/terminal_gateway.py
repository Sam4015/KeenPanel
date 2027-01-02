"""WSS terminal on the existing HTTPS gateway, with one SSH transport per tab."""
import asyncio
import errno
import json
from time import monotonic

import paramiko
from aiohttp import WSMsgType, web
from asgiref.sync import sync_to_async
from django.conf import settings

from . import terminal, terminal_access, wg_transport
from .wg_acl import FirewallError
from .wg_onboarding import LoginBusy
from .wireguard import HubError
from .secrets import decrypt_secret
from .wg_ssh import _transport_log, stop

IDLE_SECONDS = 900
CHECK_SECONDS = 5


class Failure(Exception):
    """Only panel-defined messages may reach the browser."""


async def control(ws, timeout):
    message = await ws.receive(timeout=timeout)
    if message.type != WSMsgType.TEXT or len(message.data) > 4096:
        raise terminal.Denied
    data = json.loads(message.data)
    if not isinstance(data, dict):
        raise terminal.Denied
    return data


def dimensions(data):
    cols, rows = data.get("cols"), data.get("rows")
    if type(cols) != int or type(rows) != int or not (2 <= cols <= 600 and 1 <= rows <= 300):
        raise terminal.Denied
    return cols, rows


def handshake(sock, ip, port):
    sock.settimeout(6)
    try:
        sock.connect((ip, port))
    except ConnectionRefusedError:
        raise Failure(f"{ip}:{port} · Соединение отклонено. Проверьте порт и запуск SSH в Entware.") from None
    except TimeoutError:
        raise Failure(f"{ip}:{port} · Нет ответа за 6 секунд. Проверьте туннель и правила доступа к SSH.") from None
    except OSError as exc:
        if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENOKEY, errno.ENETDOWN):
            raise Failure(f"{ip}:{port} · Нет маршрута через AmneziaWG. Проверьте туннель и адрес.") from None
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise Failure(f"{ip}:{port} · Система запретила подключение к SSH.") from None
        raise Failure(f"{ip}:{port} · Ошибка соединения через AmneziaWG.") from None
    ssh = paramiko.Transport(sock)
    ssh.set_log_channel(_transport_log.name)
    ssh.banner_timeout = ssh.auth_timeout = 7
    try:
        ssh.start_client(timeout=8)
        return ssh, ssh.get_remote_server_key().fingerprint
    except Exception:
        ssh.close()
        raise Failure("Сервис не подтвердил SSH. Проверьте порт Entware.") from None


def login(ssh, user, password, size):
    ssh.auth_password(user, password, fallback=False)
    if not ssh.is_authenticated():
        raise Failure("Не удалось войти в Entware.")
    channel = ssh.open_session(timeout=5)
    channel.settimeout(6)
    channel.set_combine_stderr(True)
    channel.get_pty(term="xterm-256color", width=size[0], height=size[1])
    channel.invoke_shell()
    return channel


async def relay(ws, channel, grant_id):
    last_input = monotonic()
    deadline = last_input + 7200

    async def to_browser():
        # A Paramiko channel poll fd wakes up on data or EOF, without a busy loop.
        loop = asyncio.get_running_loop()
        ready = asyncio.Event()
        fd = channel.fileno()
        while True:
            if not channel.recv_ready() and not channel.closed:
                ready.clear()
                loop.add_reader(fd, ready.set)
                try:
                    await ready.wait()
                finally:
                    loop.remove_reader(fd)
            data = await asyncio.to_thread(channel.recv, 32768)
            if not data:
                return
            await asyncio.wait_for(ws.send_bytes(data), 15)

    async def to_router():
        nonlocal last_input
        async for message in ws:
            if message.type == WSMsgType.BINARY and message.data:
                last_input = monotonic()
                await asyncio.wait_for(asyncio.to_thread(channel.sendall, message.data), 10)
            elif message.type == WSMsgType.TEXT and len(message.data) <= 100:
                size = json.loads(message.data)
                if not isinstance(size, dict):
                    raise terminal.Denied
                await asyncio.wait_for(asyncio.to_thread(channel.resize_pty, *dimensions(size)), 5)
            else:
                return

    async def monitor():
        while True:
            await asyncio.sleep(CHECK_SECONDS)
            if monotonic() - last_input >= IDLE_SECONDS:
                raise Failure("Сеанс завершён после 15 минут бездействия.")
            if monotonic() >= deadline:
                raise Failure("Сеанс завершён через два часа. Подключитесь заново.")
            await sync_to_async(terminal.keep_alive)(grant_id)

    tasks = [asyncio.create_task(fn()) for fn in (monitor, to_browser, to_router)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def session(ws, grant, sock):
    ssh, fingerprint = await asyncio.wait_for(
        asyncio.to_thread(handshake, sock, grant.address, grant.port), 16)
    try:
        profile = terminal.current_profile(grant.peer)
        pinned = bool(profile and profile.port == grant.port and profile.binding == grant.binding)
        if pinned and profile.fingerprint != fingerprint:
            raise Failure("Ключ SSH изменился. Вход заблокирован. Сверьте ключ на роутере перед заменой профиля.")
        if grant.saved and (not pinned or profile.username != grant.username):
            raise terminal.Denied
        await ws.send_json({"type": "host", "fingerprint": fingerprint, "trusted": pinned})
        reply = await control(ws, 60)
        if reply.get("accept") != fingerprint:
            raise terminal.Denied
        size = dimensions(reply)
        await sync_to_async(terminal.checked)(pk=grant.pk, redeemed=True)
        password = decrypt_secret(profile.encrypted_password) if grant.saved else reply.pop("password", "")
        if not isinstance(password, str) or not 1 <= len(password) <= 512 or "\x00" in password:
            raise Failure("Проверьте пароль Entware.")
        channel = await asyncio.wait_for(
            asyncio.to_thread(login, ssh, grant.username, password, size), 18)
        profile_id = await sync_to_async(terminal.authenticated)(grant.pk, fingerprint, password)
        del password, reply
        await ws.send_json({"type": "ready", "profile": profile_id})
        await relay(ws, channel, grant.pk)
    finally:
        stop(sock)
        await asyncio.to_thread(ssh.close)


async def connect(request, host_id):
    if (request.method != "GET" or request.headers.getall("Origin", []) != ["https://" + settings.WG_PANEL_HOST]
            or request.headers.get("Upgrade", "").lower() != "websocket"):
        raise web.HTTPForbidden()
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=65536, compress=False)
    await ws.prepare(request)
    grant = None
    problem = None
    try:
        first = await control(ws, 8)
        grant = await sync_to_async(terminal.redeem)(host_id, first.get("ticket"))
        await sync_to_async(terminal_access.prepare, thread_sensitive=False)(grant)
        await sync_to_async(terminal.checked)(pk=grant.pk, redeemed=True)
        with wg_transport.device_socket(grant.peer.ip) as sock:
            try:
                await session(ws, grant, sock)
            finally:
                stop(sock)
    except terminal.Denied:
        problem = "Сеанс недействителен. Откройте подключение заново."
    except (Failure, FirewallError, HubError, LoginBusy) as exc:
        problem = str(exc)
    except paramiko.AuthenticationException:
        problem = "Вход отклонён. Проверьте логин и пароль Entware."
    except asyncio.TimeoutError:
        problem = "Истекло время ожидания SSH."
    except Exception:
        # Never pass banners, credentials or terminal contents into access/error logs.
        problem = "Соединение с терминалом прервано."
    finally:
        if grant:
            await sync_to_async(terminal_access.close, thread_sensitive=False)(grant)
    if not ws.closed:
        try:
            if problem:
                await ws.send_json({"type": "error", "message": problem})
            await ws.close()
        except ConnectionError:
            pass
    return ws
