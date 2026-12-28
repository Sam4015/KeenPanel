"""One authorised read from the router's native CLI during initial AmneziaWG setup."""
import json
import logging
import re
import socket
from contextlib import contextmanager
from threading import Timer

import paramiko
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.fernet import InvalidToken
from django.conf import settings
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.debug import sensitive_variables

from . import notifications, wg_transport
from .secrets import decrypt_secret

# Paramiko can log peer-controlled banners, including authentication messages.
_transport_log = logging.getLogger("panel.cli_transport")
_transport_log.addHandler(logging.NullHandler())
_transport_log.propagate = False

_PROMPT = re.compile(rb"(?:^|[\r\n])[ \t]*\(config\)>[ \t\r\n]*\Z")
_FIELD = re.compile(r"^\s*(default-domain(?:-certificate-valid)?|ndns-domain(?:-acme|-error)?)\s*:\s*(\S+)\s*$")
_LIMIT = 16384
# Only nonprinting terminal decorations. Do not remove arbitrary control
# sequences or turn a generic shell prompt into a Keenetic one.
_DECORATION = re.compile(rb"\x1b\[(?:[0-9;]*m|[012]?K|\?(?:25|2004)[hl])")
_ENTER = re.compile(rb"(?:^|[\r\n])[ \t]*press (?:enter|return) to (?:start|continue)[.: ]*\Z", re.I)
MESSAGES = {
    "transport": "Не удалось открыть соединение через туннель. Проверьте подключение AmneziaWG.",
    "refused": "Соединение с портом 22 отклонено. Проверьте порт и штатную службу SSH на роутере.",
    "timeout": "Порт 22 не ответил через AmneziaWG. Проверьте доступ с адреса хаба на интерфейсе туннеля.",
    "handshake": "Порт 22 ответил, но установить сеанс SSH не удалось. Проверьте, какая служба слушает порт.",
    "method": "Сервер SSH не разрешил вход по паролю для этой учётной записи.",
    "auth": "Вход по SSH не подтверждён. Проверьте права пользователя на доступ к командной строке.",
    "unconfirmed": "Сеанс прервался при входе по SSH. Проверьте журнал роутера.",
    "session": "Вход по SSH выполнен. Роутер не открыл канал командной строки.",
    "shell": "Вход по SSH выполнен. Не удалось запустить консоль. Проверьте права на командную строку.",
    "silent": "Вход по SSH выполнен. Консоль не прислала приглашение. Команда не отправлена.",
    "cli": "Вход по SSH выполнен. Панель не распознала консоль Keenetic. Команда не отправлена.",
    "command": "Вход по SSH выполнен. Не получен полный ответ на show acme.",
    "missing": "Вход по SSH выполнен. В ответе show acme нет однозначного имени действующего сертификата.",
    "found": "Имя получено через SSH. Панель ещё не подтвердила доступ к RCI по HTTPS.",
}

_ERRORS = (OSError, EOFError, ValueError, RecursionError, InvalidToken, UnsupportedAlgorithm, paramiko.SSHException)


class StepError(Exception):
    """Only allow panel-defined codes out of a failed SSH exchange."""


class PortUnavailable(StepError):
    """TCP connect failed before an SSH session could start."""


@contextmanager
def step(code):
    try:
        yield
    except _ERRORS as exc:
        if code == "transport":
            if isinstance(exc, ConnectionRefusedError):
                code = "refused"
            elif isinstance(exc, TimeoutError):
                code = "timeout"
        elif code == "unconfirmed":
            if isinstance(exc, paramiko.BadAuthenticationType):
                code = "method"
            elif isinstance(exc, paramiko.AuthenticationException):
                code = "auth"
        raise StepError(code) from None


def permission(peer, username, password):
    """Tie first-contact consent to this exact peer, owner, lease and encrypted login."""
    state = (peer.router.owner_id, peer.router_id, peer.pk, peer.public, peer.ip, username, password)
    return salted_hmac("keenetic-native-ssh-once", repr(state), algorithm="sha256").hexdigest()


def certificate_name(output):
    """Only take a validated certificate name, never a URL or arbitrary CLI text."""
    if len(output) > _LIMIT:
        return
    text = _DECORATION.sub(b"", output).decode("utf-8").strip()
    if text.partition("\n")[0].strip() == "show acme":
        text = text[len("show acme"):].strip()
    if text.startswith("{"):
        return wg_transport.acme_name(json.loads(text), allow_ndns=True)
    fields = {}
    for line in text.splitlines():
        match = _FIELD.fullmatch(line)
        if not match:
            continue
        name, value = match.groups()
        if name in fields:
            return
        if name.endswith(("-valid", "-acme", "-error")):
            value = {"yes": True, "true": True, "no": False, "false": False}.get(value.lower())
        fields[name] = value
    return wg_transport.acme_name(fields, allow_ndns=True)


def read_prompt(channel, *, initial=False):
    buf = bytearray()
    wake = initial
    while len(buf) <= _LIMIT:
        try:
            data = channel.recv(2048)
        except TimeoutError:
            if not wake or _DECORATION.sub(b"", buf).strip():
                break
            # A silent terminal may wait for Enter. Never repeat the command.
            wake = False
            channel.sendall(b"\r")
            continue
        if not data:
            break
        buf.extend(data)
        if len(buf) > _LIMIT:
            break
        # The escape sequence and the prompt can span multiple SSH packets.
        plain = _DECORATION.sub(b"", buf).replace(b"\r\x00", b"\r")
        match = _PROMPT.search(plain)
        if match:
            return plain[:match.start()]
        if wake and _ENTER.search(plain):
            channel.sendall(b"\r")
            wake = False
    if initial and not _DECORATION.sub(b"", buf).strip():
        raise StepError("silent")
    raise ValueError("Missing or oversized CLI prompt")


def read_console(transport):
    # Some SSH servers reject PTY allocation but allow an interactive channel.
    # Only retry this specific negotiation, on the same authenticated transport.
    for pty in (True, False):
        with step("session"):
            channel = transport.open_session(timeout=2)
        with channel:
            # Interactive prompts may use SSH extended data (stderr).
            channel.set_combine_stderr(True)
            channel.settimeout(3)
            if pty:
                try:
                    channel.get_pty(term="vt100", width=160, height=100)
                except paramiko.SSHException:
                    if transport.is_active():
                        continue
                    raise StepError("session") from None
            with step("shell"):
                channel.invoke_shell()
            with step("cli"):
                read_prompt(channel, initial=True)
            with step("command"):
                channel.sendall(b"show acme\r\n")
                output = read_prompt(channel)
            with step("missing"):
                return certificate_name(output)


def stop(sock):
    # Bound even a server that keeps streaming without a prompt.
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


@sensitive_variables()
def read_name(connection, current):
    peer = connection.wg_peer
    # The explicitly trusted destination is the router's own IP:22, authenticated
    # by its unique AmneziaWG key. No LAN, DNS, shell arguments, local keys or agent.
    with wg_transport.device_socket(peer.ip if settings.WG_LAN_SLOTS else None) as sock:
        sock.settimeout(2)
        try:
            sock.connect((peer.ip, 22))
        except (ConnectionRefusedError, TimeoutError) as exc:
            raise PortUnavailable("timeout" if isinstance(exc, TimeoutError) else "refused") from None
        deadline = Timer(9, stop, args=(sock,))
        deadline.daemon = True
        deadline.start()
        try:
            with paramiko.Transport(sock) as transport:
                transport.set_log_channel(_transport_log.name)
                transport.banner_timeout = transport.auth_timeout = 3
                with step("handshake"):
                    transport.start_client(timeout=3)
                    transport.get_remote_server_key()
                if (peer.tunnel[0] != "online" or not current.exists()):
                    raise OSError("Stale onboarding")
                with step("unconfirmed"):
                    transport.auth_password(connection.username, decrypt_secret(connection.password[7:]), fallback=False)
                    if not transport.is_authenticated():
                        raise StepError("unconfirmed")
                notifications.login(peer.router, "Получение имени сертификата через SSH")
                return read_console(transport)
        finally:
            deadline.cancel()


@sensitive_variables()
def discover(connection):
    peer = connection.wg_peer
    if (not connection.wg_setup_started or not connection.wg_ssh_once or not peer.public
            or connection.auth_method != "digest" or not connection.username
            or not connection.password.startswith("fernet$") or peer.tunnel[0] != "online"
            or connection.router_id != peer.router_id or connection.wg_tls_pin != "pending"
            or connection.endpoint != wg_transport.auto_endpoint(peer)
            or not constant_time_compare(connection.wg_ssh_once, permission(peer, connection.username, connection.password))):
        return
    current = wg_transport.pending_profile(connection).filter(
        router_id=peer.router_id, router__owner_id=peer.router.owner_id, wg_peer__router_id=peer.router_id,
        router__wireguardlease__ip=peer.ip, wg_setup_started=connection.wg_setup_started,
        checked_at=connection.checked_at)
    # Claim before any network I/O. Timer ticks, browser refreshes and retries do
    # not re-submit a router password to SSH, even if a worker crashes.
    if not current.filter(wg_ssh_once=connection.wg_ssh_once).update(wg_ssh_once=""):
        raise OSError("Stale SSH permission")
    grant = connection.wg_ssh_once
    connection.wg_ssh_once = ""
    name = None
    current = current.filter(wg_ssh_once="")
    try:
        with step("transport"):
            name = read_name(connection, current)
        result = "found" if name else "missing"
    except StepError as exc:
        result = exc.args[0]
        if isinstance(exc, PortUnavailable):
            # Only next_check can carry this over, together with a scheduled
            # first-contact retry. A crash or any later error fails closed.
            connection._unused_ssh_grant = grant
    if not current.update(wg_ssh_result=result):
        raise OSError("Stale onboarding")
    connection.wg_ssh_result = result
    return name
