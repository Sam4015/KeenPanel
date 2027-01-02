"""Integration with an in-process SSH server. Never connect to a real router."""
import asyncio
import errno
import hashlib
import json
import socket
import threading
import uuid
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import urlsplit

import paramiko
from aiohttp import ClientSession, WSServerHandshakeError
from aiohttp.test_utils import TestServer
from asgiref.sync import async_to_sync, sync_to_async
from django.test import Client, TransactionTestCase, override_settings
from django.utils import timezone

from . import terminal, wg_proxy
from .models import Connection, ProxyOrigin, Router, TerminalGrant, TerminalProfile, User, WireGuardLease, WireGuardPeer
from .secrets import decrypt_secret
from .test_wireguard import CONFIG, KEY

HOST = CONFIG["WG_PANEL_HOST"]
ORIGIN = "https://" + HOST
LOGIN = {"mode": "manual", "username": "root", "port": "222", "remember": "yes"}


class SSHStub(paramiko.ServerInterface):
    def __init__(self):
        self.attempts = []
        self.ready = threading.Event()

    def check_auth_password(self, username, password):
        self.attempts.append(username)
        return paramiko.AUTH_SUCCESSFUL if password == "example-only" else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, *args):
        self.size = (width, height)
        return True

    def check_channel_window_change_request(self, channel, width, height, *args):
        self.size = (width, height)
        return True

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True


@override_settings(**CONFIG, WG_LAN_SLOTS=4)
class TerminalTests(TransactionTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.host_key = paramiko.RSAKey.generate(2048)

    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = Router.objects.create(owner=self.owner, name="Дом")
        self.lease = WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        self.peer = WireGuardPeer.objects.create(router=self.router, registered=True, public=KEY)
        self.rci = Connection.objects.create(router=self.router, wg_peer=self.peer, method="vpn",
                                             interfaces_data=[{"rci_id": "Bridge0", "ipv4": "192.168.1.1/24"}])
        self.path = f"/terminal/{self.router.pk}/"

    def post(self, data, path="connect"):
        return self.client.post(self.path + path + "/", data, secure=True, HTTP_HOST=HOST)

    def test_owner_csrf_lease_port_and_profile_validation(self):
        page = self.client.get("/terminal/", secure=True, HTTP_HOST=HOST)
        self.assertContains(page, "Дом")
        self.assertIn("no-store", page.headers["Cache-Control"])
        for value in ("0", "65536", "127.0.0.1:22", "admin"):
            self.assertEqual(self.post(dict(LOGIN, port=value)).status_code, 400)
        self.assertEqual(self.post({"mode": "saved"}).status_code, 409)
        other = Client(enforce_csrf_checks=True)
        other.force_login(self.owner)
        self.assertEqual(other.post(self.path+"connect/", LOGIN, secure=True, HTTP_HOST=HOST).status_code, 403)
        self.lease.released_at = timezone.now()
        self.lease.save()
        self.assertEqual(self.post(LOGIN).status_code, 409)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertNotContains(self.client.get("/terminal/", secure=True, HTTP_HOST=HOST), "Дом")
        self.assertEqual(self.post(LOGIN).status_code, 404)
        self.assertEqual(self.post({}, "forget").status_code, 404)
        self.assertFalse(TerminalGrant.objects.exists())

    @override_settings(WG_HTTP_ORIGINS=True)
    def test_bound_single_use_ticket_and_revocation(self):
        self.assertEqual(self.post(LOGIN).status_code, 503)
        origin = ProxyOrigin.objects.create(host_id=uuid.uuid4())
        auth = self.post(LOGIN).json()
        host = origin.pk.hex
        self.assertIn(host, auth["url"])
        self.assertNotIn(auth["ticket"], auth["url"])
        with self.assertRaises(terminal.Denied):
            terminal.redeem("a"*32, auth["ticket"])
        grant = terminal.redeem(host, auth["ticket"])
        with self.assertRaises(terminal.Denied):
            terminal.redeem(host, auth["ticket"])
        self.peer.enabled = False
        self.peer.save()
        with self.assertRaises(terminal.Denied):
            terminal.checked(pk=grant.pk)
        self.peer.enabled = True
        self.peer.save()
        self.client.logout()
        with self.assertRaises(terminal.Denied):
            terminal.checked(pk=grant.pk)

    def test_expired_ticket_and_changed_identity(self):
        for expired in [True, False]:
            auth = self.post(LOGIN).json()
            if expired:
                TerminalGrant.objects.update(expires=timezone.now() - timedelta(seconds=1))
            else:
                self.lease.ip = "10.77.0.3"
                self.lease.save()
            with self.assertRaises(terminal.Denied):
                terminal.redeem(urlsplit(auth["url"]).hostname.split(".")[0], auth["ticket"])

    async def exchange(self, auth, *, saved=False, failure=None, password="example-only"):
        stub = SSHStub()
        left, right = socket.socketpair()
        remote = paramiko.Transport(right)
        remote.add_server_key(self.host_key)
        addresses = []

        class TunnelSocket(socket.socket):
            def connect(inner, dest):
                addresses.append(dest)

        local = TunnelSocket(fileno=left.detach())

        def serve():
            try:
                remote.start_server(server=stub)
                channel = remote.accept(5)
                if channel and stub.ready.wait(5):
                    channel.sendall(b"Entware ready")
                    channel.sendall(channel.recv(1024))
                    channel.recv(1)
            except (OSError, EOFError, paramiko.SSHException):
                pass

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        headers = {"Host": urlsplit(auth["url"]).netloc, "Origin": ORIGIN, "X-Forwarded-Proto": "https"}
        try:
            async with TestServer(wg_proxy.application()) as server, ClientSession() as browser:
                addr = server.make_url(terminal.PATH)
                with self.assertRaises(WSServerHandshakeError):
                    await browser.ws_connect(addr, headers=dict(headers, Origin="https://other.invalid"))
                with patch("panel.wg_transport.device_socket", return_value=local) as device:
                    async with browser.ws_connect(addr, headers=headers) as ws:
                        await ws.send_json({"ticket": auth["ticket"]})
                        msg = await ws.receive_json(timeout=7)
                        device.assert_called_once_with("10.77.0.2")
                        self.assertEqual(addresses, [(auth["address"], 222)])
                        self.assertEqual(stub.attempts, [])
                        if failure == "key":
                            self.assertIn("Ключ SSH изменился", msg["message"])
                            return
                        self.assertEqual(msg["fingerprint"], self.host_key.fingerprint)
                        self.assertEqual(msg["trusted"], saved)
                        await ws.send_json({"accept": msg["fingerprint"], "cols": 90, "rows": 26,
                                            "password": "" if saved else password})
                        result = await ws.receive_json(timeout=8)
                        if failure == "auth":
                            self.assertEqual(result["type"], "error")
                            return
                        self.assertEqual(result["type"], "ready")
                        self.assertEqual(stub.attempts, ["root"])
                        self.assertEqual(stub.size, (90, 26))
                        self.assertEqual(await ws.receive_bytes(timeout=5), b"Entware ready")
                        await ws.send_str('{"cols":72,"rows":24}')
                        await ws.send_bytes("Привет".encode())
                        self.assertEqual(await ws.receive_bytes(timeout=5), "Привет".encode())
                        self.assertEqual(stub.size, (72, 24))
                        if failure == "logout":
                            await sync_to_async(self.client.logout)()
                            result = await ws.receive_json(timeout=4)
                            self.assertIn("Сеанс недействителен", result["message"])
                        if failure == "idle":
                            with patch("panel.terminal_gateway.IDLE_SECONDS", 0):
                                result = await ws.receive_json(timeout=4)
                                self.assertIn("бездействия", result["message"])
                        await ws.close()
        finally:
            remote.close()
            local.close()
            await asyncio.to_thread(worker.join, 2)

    def test_real_ssh_pty_save_reconnect_mismatch_and_forget(self):
        auth = self.post(dict(LOGIN, host="127.0.0.1")).json()
        async_to_sync(self.exchange)(auth)
        profile = TerminalProfile.objects.get()
        self.assertFalse(TerminalGrant.objects.exists())
        self.assertEqual(decrypt_secret(profile.encrypted_password), "example-only")
        self.assertNotIn("example-only", profile.encrypted_password)
        page = self.client.get("/terminal/", secure=True, HTTP_HOST=HOST)
        self.assertNotContains(page, profile.encrypted_password)
        self.assertNotContains(page, "example-only")
        data = {"mode": "saved", "profile": profile.pk}
        async_to_sync(self.exchange)(self.post(data).json(), saved=True)
        profile.fingerprint = "different"
        profile.save()
        async_to_sync(self.exchange)(self.post(data).json(), saved=True, failure="key")
        self.assertEqual(self.post(data, "forget").status_code, 200)
        self.assertFalse(TerminalProfile.objects.exists())
        self.assertEqual(self.post(data).status_code, 409)

    def test_wrong_password_and_one_time_login_do_not_save(self):
        async_to_sync(self.exchange)(self.post(LOGIN).json(), failure="auth", password="wrong")
        self.assertFalse(TerminalProfile.objects.exists())
        async_to_sync(self.exchange)(self.post(dict(LOGIN, remember="no")).json())
        self.assertFalse(TerminalProfile.objects.exists())

    @patch("panel.terminal_gateway.CHECK_SECONDS", 0.1)
    def test_disconnect_on_idle_or_logout(self):
        for reason in ("idle", "logout"):
            with self.subTest(reason=reason):
                auth = self.post(dict(LOGIN, remember="no")).json()
                async_to_sync(self.exchange)(auth, failure=reason)
                self.assertFalse(TerminalGrant.objects.exists())
                self.assertFalse(TerminalProfile.objects.exists())

    def test_no_lan_never_falls_back_to_tunnel(self):
        for rows in ([], [{"rci_id": "Bridge0", "ipv4": self.peer.ip + "/24"}]):
            self.rci.interfaces_data = rows
            self.rci.save()
            page = self.client.get("/terminal/", secure=True, HTTP_HOST=HOST)
            self.assertContains(page, "Локальный IP не подтверждён")
            self.assertNotContains(page, self.peer.ip)
            self.assertEqual(self.post(LOGIN).status_code, 409)
            self.assertEqual(self.post(dict(LOGIN, address=self.peer.ip)).status_code, 409)
        self.assertFalse(TerminalGrant.objects.exists())

    @override_settings(WG_LAN_SLOTS=0)
    def test_lan_isolation_required(self):
        self.assertEqual(self.post(LOGIN).status_code, 409)
        self.assertFalse(TerminalGrant.objects.exists())

    def test_legacy_vpn_ticket_and_profile_cannot_authorize_lan(self):
        identity = [self.peer.pk, self.peer.public, self.peer.ip, self.router.pk, self.owner.pk]
        legacy = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
        auth = self.post(LOGIN).json()
        TerminalGrant.objects.update(binding=legacy)
        with self.assertRaises(terminal.Denied):
            terminal.redeem(urlsplit(auth["url"]).hostname.split(".")[0], auth["ticket"])
        old = TerminalProfile.objects.create(peer=self.peer, binding=legacy, username="legacy_user",
                                             port=222, fingerprint="old", encrypted_password="unused")
        page = self.client.get("/terminal/", secure=True, HTTP_HOST=HOST)
        self.assertNotContains(page, "legacy_user")
        self.assertNotContains(page, self.peer.ip)
        self.assertContains(page, 'data-renew="yes"')
        self.assertEqual(self.post({"mode": "saved", "profile": old.pk}).status_code, 409)
        auth = self.post(dict(LOGIN, profile=old.pk)).json()
        async_to_sync(self.exchange)(auth)
        profile = TerminalProfile.objects.get()
        self.assertNotEqual(profile.pk, old.pk)
        self.assertEqual(profile.binding, terminal.binding(self.peer, "192.168.1.1"))

    def test_lan_only_and_host_key_scope(self):
        lan = "192.168.1.1"
        for bad in ["127.0.0.1", self.peer.ip, "10.77.0.3", "192.168.1.21", ""]:
            self.assertEqual(self.post(dict(LOGIN, address=bad)).status_code, 409)
        auth = self.post(LOGIN).json()
        self.assertEqual(auth["address"], lan)
        async_to_sync(self.exchange)(auth)
        profile = TerminalProfile.objects.get()
        data = {"mode": "saved", "profile": profile.pk}
        self.assertEqual(self.post(dict(data, address=self.peer.ip)).status_code, 409)
        auth = self.post(data).json()
        self.assertEqual(auth["address"], lan)
        async_to_sync(self.exchange)(auth, saved=True)
        auth = self.post(data).json()
        self.rci.interfaces_data = [{"rci_id": "Bridge0", "ipv4": "192.168.1.254/24"}]
        self.rci.save()
        with self.assertRaises(terminal.Denied):
            terminal.redeem(urlsplit(auth["url"]).hostname.split(".")[0], auth["ticket"])
        self.assertEqual(self.post(data).status_code, 409)

    def test_custom_home_routed_only_while_redeemed(self):
        from .wireguard import inventory, reconcile
        home = "192.168.42.1"
        self.rci.interfaces_data = [{"rci_id": "Bridge0", "ipv4": home + "/24"}]
        self.rci.save()
        def routes():
            with patch("panel.wireguard.socket.socket") as factory:
                sock = factory.return_value.__enter__.return_value
                sock.makefile.return_value.__enter__.return_value.readline.return_value = json.dumps(
                    {"transport": "amneziawg-2.0", "public": KEY, "stats": {KEY: [0, 0, 0]}})
                reconcile(inventory())
                return json.loads(sock.sendall.call_args.args[0]).get("app_lan")
        auth = self.post(LOGIN).json()
        self.assertIsNone(routes())
        grant = terminal.redeem(urlsplit(auth["url"]).hostname.split(".")[0], auth["ticket"])
        self.assertEqual(routes(), {KEY: home})
        terminal.release(grant.pk)
        self.assertIsNone(routes())

    def test_connect_problems_before_password_have_distinct_messages(self):
        from .terminal_gateway import handshake, Failure
        from unittest.mock import Mock
        for exc, reason in [(ConnectionRefusedError(), "отклонено"), (TimeoutError(), "Нет ответа"),
                            (OSError(errno.EHOSTUNREACH, "private"), "Нет маршрута")]:
            sock = Mock()
            sock.connect.side_effect = exc
            with self.assertRaisesRegex(Failure, "192.168.1.1:222.*" + reason):
                handshake(sock, "192.168.1.1", 222)

    def test_gateway_revokes_temporary_access_after_failed_ssh_auth(self):
        self.peer.firewall_enabled = True
        self.peer.save()
        changes = []

        def change(permit, operation):
            changes.append((operation, permit.source, permit.destination, permit.port))
            return "digest"

        with patch("panel.terminal_access.RouterACL") as adapter:
            api = adapter.return_value
            api.device = "Wireguard1"
            api.confirmed.return_value = True
            api.state.manual.return_value = None
            api.state.own.side_effect = lambda rule: (rule.fingerprint, rule.attached)
            api.change.side_effect = change
            async_to_sync(self.exchange)(self.post(LOGIN).json(), failure="auth", password="wrong")
        self.assertEqual(changes, [(action, "10.77.0.1", "192.168.1.1", 222)
                                   for action in ("create", "bind", "unbind", "remove")])
        self.assertFalse(self.peer.permits.exists())
        self.assertFalse(TerminalGrant.objects.exists())
        self.assertFalse(TerminalProfile.objects.exists())
