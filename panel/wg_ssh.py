"""One authorised read from the router's native CLI during initial AmneziaWG setup."""
import json
import logging
import re
import socket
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

_PROMPT = re.compile(rb"(?:^|[\r\n])\(config\)>[ \t]*$")
_FIELD = re.compile(r"^\s*(default-domain(?:-certificate-valid)?|ndns-domain(?:-acme|-error)?)\s*:\s*(\S+)\s*$")
_LIMIT = 16384


def permission(peer, username, password):
    """Tie first-contact consent to this exact peer, owner, lease and encrypted login."""
    state = (peer.router.owner_id, peer.router_id, peer.pk, peer.public, peer.ip, username, password)
    return salted_hmac("keenetic-native-ssh-once", repr(state), algorithm="sha256").hexdigest()


def certificate_name(output):
    """Only take a validated certificate name, never a URL or arbitrary CLI text."""
    if len(output) > _LIMIT:
        return
    text = output.decode("utf-8").strip()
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


def read_prompt(channel):
    buf = bytearray()
    while len(buf) <= _LIMIT:
        data = channel.recv(2048)
        if not data:
            break
        buf.extend(data)
        match = _PROMPT.search(buf)
        if match and len(buf) <= _LIMIT:
            return bytes(buf[:match.start()])
    raise ValueError("Missing or oversized CLI prompt")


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
        sock.connect((peer.ip, 22))
        deadline = Timer(9, stop, args=(sock,))
        deadline.daemon = True
        deadline.start()
        try:
            with paramiko.Transport(sock) as transport:
                transport.set_log_channel(_transport_log.name)
                transport.banner_timeout = transport.auth_timeout = 3
                transport.start_client(timeout=3)
                transport.get_remote_server_key()  # Key exchange must have completed.
                if (peer.tunnel[0] != "online" or not current.exists()):
                    raise OSError("Stale onboarding")
                transport.auth_password(connection.username, decrypt_secret(connection.password[7:]), fallback=False)
                if not transport.is_authenticated():
                    return None
                notifications.login(peer.router, "Получение имени сертификата через SSH")
                with transport.open_session(timeout=2) as channel:
                    channel.settimeout(3)
                    channel.get_pty(term="dumb", width=160, height=100)
                    channel.invoke_shell()
                    read_prompt(channel)  # Only send a command to the native (config)> CLI.
                    channel.sendall(b"show acme\r\n")
                    return certificate_name(read_prompt(channel))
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
    connection.wg_ssh_once = ""
    try:
        name = read_name(connection, current.filter(wg_ssh_once=""))
    except (OSError, EOFError, ValueError, RecursionError, InvalidToken, UnsupportedAlgorithm, paramiko.SSHException):
        name = None
    if not current.filter(wg_ssh_once="").exists():
        raise OSError("Stale onboarding")
    return name
