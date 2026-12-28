"""One real SSH session and a strict SNI listener on an isolated loopback fixture."""
import json
import socket
import ssl
import threading
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import paramiko
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone

from . import wg_ssh, wg_transport
from .management.commands.check_status import refresh_connection
from .management.commands.wg_onboard import tick
from .models import Connection, PanelEvent, User, WireGuardPeer
from .test_wireguard import CONFIG, SERVER
from .test_wg_https import tls_router
from .test_wg_upgrade import NAME, router_pair


class CLI(paramiko.ServerInterface):
    def __init__(self):
        self.open = threading.Event()
        self.allow_pty = True
        self.logins = []
        self.commands = []

    def check_auth_password(self, username, password):
        self.logins.append((username, password))
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return self.allow_pty

    def check_channel_shell_request(self, channel):
        self.open.set()
        return True


@contextmanager
def router_cli(*, native=True, colored=False, valid=True, pty=True, enter=False, stderr=False):
    server = CLI()
    server.allow_pty = pty
    key = paramiko.RSAKey.generate(2048)
    destinations = []
    original = wg_transport.device_socket
    errors = []

    def serve():
        try:
            with listener.accept()[0] as sock, paramiko.Transport(sock) as transport:
                transport.add_server_key(key)
                transport.start_server(server=server)
                channel = transport.accept(3)
                if not pty:
                    channel = transport.accept(3)
                if channel is None or not server.open.wait(3):
                    return
                channel.settimeout(3)
                prompt = b"\x1b[32m(config)>\x1b[0m " if colored else b"(config)> "
                if enter:
                    channel.sendall(b"KeeneticOS\r\nPress ENTER to continue...")
                    assert channel.recv(128) == b"\r"
                    prompt = b"  \x1b[?25h(config)> \x1b[K\r\n"
                send_prompt = channel.sendall_stderr if stderr else channel.sendall
                send_prompt(b"KeeneticOS\r\n" + prompt if native else b"Entware # ")
                if not native:
                    channel.shutdown_write()
                cmd = channel.recv(128)
                if not cmd:
                    return
                server.commands.append(cmd)
                channel.sendall(b"show acme\r\n  default-domain: " + NAME.encode() + b"\r\n")
                channel.sendall(b"  default-domain-certificate-valid: " + (b"yes" if valid else b"no") + b"\r\n")
                send_prompt(prompt)
                channel.recv(128)
        except Exception as exc:
            errors.append(exc)

    # Inherit the fixture's routing for HTTPS and HTTP only.
    class Routed(original):
        def connect(self, address):
            if address[1] == 22:
                destinations.append((self.peer_ip, address))
                return socket.socket.connect(self, listener.getsockname())
            return super().connect(address)

    with socket.socket() as listener, patch("panel.wg_transport.device_socket", Routed):
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(5)
        listener.listen()
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        yield server, destinations
        thread.join(6)
        assert not thread.is_alive() and not errors, errors


@override_settings(**CONFIG, WG_LAN_SLOTS=2, WG_LAN_IP="192.168.1.1")
class SSHTests(TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(KEEN_WG_LOCK=Path(folder) / "lock"))
        self.enterContext(patch("panel.wireguard.reconcile", side_effect=lambda peers: {
            "public": SERVER, "stats": {p.public: (0, 0, 0) for p in peers}}))
        self.enterContext(patch("panel.wg_firewall.reconcile", return_value="OK"))
        self.client.force_login(User.objects.create_user(username="owner"))

    def create(self, **overrides):
        data = dict(name="Test", via="wg", wg_start="managed", wg_username="admin",
                    wg_password="test-password", wg_ssh="on")
        self.assertEqual(self.client.post("/routers/add/", {**data, **overrides}, secure=True).status_code, 302)
        self.peer = WireGuardPeer.objects.get()
        self.peer.handshake = self.peer.checked_at = timezone.now()
        self.peer.save()
        self.access = f"/routers/{self.peer.router_id}/wg/access/"
        return Connection.objects.get()

    def test_strict_https_with_real_ssh_then_no_further_ssh_logins(self):
        c = self.create()
        self.assertTrue(c.wg_ssh_once)
        with router_pair() as (http, tls), router_cli() as (cli, destinations):
            tick()
            c.refresh_from_db()
            self.assertEqual((c.status, c.endpoint), ("online", f"https://{NAME}:443"))
            self.assertTrue(c.wg_quick_login)
            self.assertFalse(c.wg_ssh_once or c.wg_peer.firewall_http or c.wg_setup_started)
            self.assertEqual({host for _, host in tls.requests}, {NAME + ":443"})
            tick()
            call_command("wg_check")
            refresh_connection(c)
            self.assertFalse(http.destinations)
            self.assertEqual(destinations, [(self.peer.ip, (self.peer.ip, 22))])
            self.assertEqual(PanelEvent.objects.filter(level="login", text__contains="SSH").count(), 1)
            self.assertEqual(cli.logins, [("admin", "test-password")])
            self.assertEqual(cli.commands, [b"show acme\r\n"])

    def test_port_warms_up_before_one_authorized_ssh_login(self):
        c = self.create(wg_http="on")
        path = f"/routers/{c.router_id}/"
        with router_pair() as (http, tls):
            class SlowStart(wg_transport.device_socket):
                def connect(self, address):
                    if address[1] == 22:
                        raise TimeoutError
                    super().connect(address)

            with patch("panel.wg_transport.device_socket", SlowStart), patch(
                    "panel.wg_transport.http_challenge", side_effect=wg_transport.HTTPPolicyDenied()), patch(
                    "panel.wg_transport.public_tls_name", return_value=None):
                tick()
                c.refresh_from_db()
                self.assertEqual(c.wg_retries, 1)
                self.assertTrue(c.wg_ssh_once)
                self.assertFalse(PanelEvent.objects.filter(level="warning").exists())
                page = self.client.get(path, secure=True)
                self.assertContains(page, "Ждём ответа SSH")
                self.assertNotContains(page, "Проверить повторно")
                self.assertNotContains(page, "Порт 22 не ответил")
            with router_cli() as (cli, _):
                Connection.objects.update(wg_retry_at=timezone.now() - timedelta(seconds=1))
                tick()
                tick()
                call_command("wg_check")
                c.refresh_from_db()
                self.assertEqual(c.endpoint, f"https://{NAME}:443")
                self.assertEqual(c.status, "online")
                self.assertEqual(len(cli.logins), 1)
                self.assertFalse(c.wg_ssh_once or c.wg_retry_at or http.destinations)
                hero = self.client.get(path, secure=True).content.decode().split('class="card hero">')[1].split('</section>')[0]
                self.assertIn("Открыть Keenetic", hero)
                self.assertNotIn("Проверить", hero)

    def test_permanently_closed_port_exhausts_setup_once(self):
        c = self.create()
        attempts = []
        with router_pair():
            class Closed(wg_transport.device_socket):
                def connect(self, address):
                    if address[1] == 22:
                        attempts.append(address)
                        raise ConnectionRefusedError
                    super().connect(address)

            with patch("panel.wg_transport.device_socket", Closed):
                for _ in range(4):
                    tick()
                    Connection.objects.filter(wg_retry_at__isnull=False).update(
                        wg_retry_at=timezone.now() - timedelta(seconds=1))
                Connection.objects.update(checked_at=timezone.now() - timedelta(minutes=181))
                call_command("wg_check")
                c.refresh_from_db()
                self.assertEqual(len(attempts), 4)
                self.assertFalse(c.wg_ssh_once or c.wg_setup_started)
                self.assertEqual(PanelEvent.objects.filter(level="warning").count(), 1)

    def test_first_verified_link_resumes_stalled_profile_without_ssh(self):
        c = self.create(wg_ssh="")
        router = self.peer.router
        with router_pair() as (http, tls), patch("panel.wg_ssh.read_name") as read, patch(
                "panel.management.commands.check_panel_status.probe_panel", return_value=True):
            tick()
            c.refresh_from_db()
            self.assertEqual(c.diagnostic_message, wg_transport.SNI_REQUIRED)
            router.owner.panels.create(router=router, kind="extra", domain=NAME)
            call_command("check_panel_status")
            c.refresh_from_db()
            self.assertIsNone(c.wg_setup_started)
            router.owner.panels.create(router=router, kind="router", domain=NAME)
            call_command("check_panel_status")
            tick()
            c.refresh_from_db()
            self.assertEqual(c.status, "online")
            count = len(tls.requests)
            call_command("check_panel_status")
            tick()
            self.assertEqual(len(tls.requests), count)
            self.assertFalse(http.destinations)
            read.assert_not_called()

    def test_non_cli_prompt_receives_no_command(self):
        c = self.create()
        with router_pair() as (http, tls), router_cli(native=False) as (cli, destinations):
            tick()
            c.refresh_from_db()
            self.assertFalse(cli.commands or http.destinations or tls.requests)
            self.assertFalse(c.wg_ssh_once)
            self.assertEqual(c.diagnostic_message, wg_transport.SNI_REQUIRED)
            self.assertEqual(c.wg_ssh_result, "cli")
            self.assertIn("не распознала консоль", c.ssh_notice)

    def test_no_service_keeps_approved_http_and_no_repeat(self):
        c = self.create(wg_http="on")
        with router_pair(acme={}), patch("panel.wg_ssh.read_name", side_effect=ConnectionRefusedError) as read:
            tick()
            c.refresh_from_db()
            self.assertEqual((c.status, c.endpoint), ("online", f"http://{self.peer.ip}:80"))
            self.assertFalse(c.wg_ssh_once)
            refresh_connection(c)
            read.assert_called_once()

    def test_no_extra_ssh_when_ip_tls_works(self):
        c = self.create()
        with tls_router() as tls, patch("panel.wg_ssh.read_name") as read:
            tick()
            read.assert_not_called()
            c.refresh_from_db()
            self.assertEqual(c.status, "online")
            self.assertFalse(c.wg_ssh_once)

    def test_untrusted_https_does_not_fall_back_to_http(self):
        c = self.create(wg_http="on")
        with router_pair() as (http, tls), patch("panel.wg_ssh.read_name", return_value=NAME), patch(
                "panel.wg_transport.ssl.create_default_context", return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
            tick()
            self.assertFalse(http.destinations or tls.requests)
        c.refresh_from_db()
        self.assertEqual((c.status, c.wg_tls_pin), ("offline", "pending"))

    def test_only_one_attempt_even_when_following_checks_are_due(self):
        c = self.create()
        with router_pair(), patch("panel.wg_ssh.read_name", side_effect=paramiko.AuthenticationException) as read:
            tick()
            c.refresh_from_db()
            self.assertFalse(c.wg_ssh_once)
            Connection.objects.update(checked_at=timezone.now() - timedelta(minutes=181))
            call_command("wg_check")
            read.assert_called_once()

    def test_explicit_repair_binds_profile_and_rejects_replay(self):
        c = self.create(wg_ssh="")
        with router_pair(), patch("panel.wg_ssh.read_name", return_value=NAME) as read:
            tick()
            read.assert_not_called()
            page = self.client.get(self.access, secure=True)
            self.assertContains(page, 'value="ssh"')
            self.assertNotContains(page, "test-password")
            data = dict(access="ssh", binding=page.context["pairing"]["binding"])
            self.client.post(self.access, {**data, "binding": "old"}, secure=True)
            c.refresh_from_db()
            self.assertFalse(c.wg_ssh_once)
            self.client.post(self.access, data, secure=True)
            self.client.post(self.access, data, secure=True)
            tick()
            self.client.post(self.access, data, secure=True)
            tick()
            read.assert_called_once()
            c.refresh_from_db()
            self.assertEqual(c.status, "online")
            self.assertFalse(c.wg_ssh_once)

    def test_stale_key_or_changed_password_cannot_use_consent(self):
        c = self.create()
        with patch("panel.wg_ssh.read_name") as read:
            Connection.objects.update(username="other")
            with self.assertRaises(OSError):
                wg_ssh.discover(c)
            c.refresh_from_db()
            self.assertIsNone(wg_ssh.discover(c))
            c.username = "admin"
            c.wg_peer.public = SERVER
            self.assertIsNone(wg_ssh.discover(c))
            read.assert_not_called()

    def test_color_prompt_and_command_echo(self):
        c = self.create()
        with router_pair(), router_cli(colored=True) as (cli, _):
            tick()
            c.refresh_from_db()
            self.assertEqual(c.status, "online")
            self.assertEqual(len(cli.commands), 1)
            self.assertFalse(c.wg_ssh_result)
        echoed = b"show acme\r\n" + json.dumps({
            "default-domain": NAME, "default-domain-certificate-valid": True}).encode()
        self.assertEqual(wg_ssh.certificate_name(echoed), NAME)

    def test_missing_name_after_successful_login(self):
        c = self.create()
        with router_pair(), router_cli(valid=False) as (cli, _):
            tick()
            c.refresh_from_db()
            self.assertEqual(c.wg_ssh_result, "missing")
            self.assertIn("show acme", c.ssh_notice)
            self.assertEqual(len(cli.commands), 1)

    def test_http_denial_does_not_hide_ssh_failure_or_repeat_login(self):
        c = self.create(wg_http="on")
        error = TimeoutError("peer controlled string")
        with router_pair(), patch("panel.wg_ssh.read_name", side_effect=error) as read, patch(
                "panel.wg_transport.http_challenge", side_effect=wg_transport.HTTPPolicyDenied()), patch(
                "panel.wg_transport.public_tls_name", return_value=None):
            tick()
            c.refresh_from_db()
            self.assertEqual(c.diagnostic_message, wg_transport.SNI_HTTP_DENIED)
            self.assertEqual(c.wg_ssh_result, "timeout")
            refresh_connection(c)
            read.assert_called_once()
            for page in [f"/routers/{c.router_id}/", self.access + "?edit=name"]:
                response = self.client.get(page, secure=True)
                self.assertContains(response, "Порт 22 не ответил", count=1)
                self.assertNotContains(response, str(error))
                self.assertNotContains(response, "test-password")
            data = dict(access="ssh", binding=response.context["pairing"]["binding"])
            self.client.post(self.access, data, secure=True)
            c.refresh_from_db()
            self.assertFalse(c.wg_ssh_result)
            read.side_effect = None
            read.return_value = NAME
            tick()
            c.refresh_from_db()
            self.assertEqual(c.status, "online")
            self.assertFalse(c.wg_ssh_result)
            self.assertEqual(read.call_count, 2)

    def test_stage_errors_are_classified_without_device_text(self):
        for stage, error, code in [
            ("transport", ConnectionRefusedError("private"), "refused"),
            ("handshake", paramiko.SSHException("private"), "handshake"),
            ("unconfirmed", paramiko.AuthenticationException("private"), "auth"),
            ("unconfirmed", paramiko.BadAuthenticationType("private", ["publickey"]), "method"),
            ("command", TimeoutError("private"), "command"),
        ]:
            with self.subTest(stage=stage), self.assertRaises(wg_ssh.StepError) as caught:
                with wg_ssh.step(stage):
                    raise error
            self.assertEqual(caught.exception.args, (code,))

    def test_rejected_pty_and_enter_prompt_share_one_authenticated_session(self):
        c = self.create()
        with router_pair() as (http, tls), router_cli(pty=False, enter=True) as (cli, destinations):
            tick()
            c.refresh_from_db()
            self.assertEqual((c.status, c.endpoint), ("online", f"https://{NAME}:443"))
            self.assertEqual(len(cli.logins), 1)
            self.assertEqual(len(destinations), 1)
            self.assertEqual(cli.commands, [b"show acme\r\n"])
            self.assertFalse(http.destinations)

    def test_ansi_prompt_in_chunks_and_unknown_shell(self):
        channel = Mock()
        channel.recv.side_effect = [b"Keenetic\r\x00 \x1b[?2", b"5l(config)", b">\x1b[", b"K "]
        self.assertEqual(wg_ssh.read_prompt(channel, initial=True), b"Keenetic")
        channel.sendall.assert_not_called()
        for text in [b"root@router:~ # ", b"Entware (config)> ", b"(config)> command", b"hello>", b"x"*17000]:
            channel.recv.side_effect = [text, b""]
            with self.assertRaises(ValueError):
                wg_ssh.read_prompt(channel, initial=True)
            channel.sendall.assert_not_called()

    def test_prompt_on_stderr(self):
        c = self.create()
        with router_pair(), router_cli(stderr=True) as (cli, _):
            tick()
            c.refresh_from_db()
            self.assertEqual((c.status, c.endpoint), ("online", f"https://{NAME}:443"))
            self.assertEqual(len(cli.commands), 1)

    def test_silent_channel_only_wakes_once(self):
        channel = Mock()
        channel.recv.side_effect = [TimeoutError, TimeoutError]
        with self.assertRaisesRegex(wg_ssh.StepError, "silent"):
            wg_ssh.read_prompt(channel, initial=True)
        channel.sendall.assert_called_once_with(b"\r")

    def test_verified_card_link_before_ssh_and_without_public_requests(self):
        c = self.create()
        router = self.peer.router
        name = "office.netcraze.link"
        router.owner.panels.create(router=router, kind="router", domain=name, status="online", checked_at=timezone.now())
        with router_pair(hostname=name) as (http, tls), patch("panel.wg_ssh.read_name") as read:
            tick()
            c.refresh_from_db()
            self.assertEqual((c.status, c.endpoint), ("online", f"https://{name}:443"))
            self.assertEqual(set(tls.destinations), {(self.peer.ip, 443)})
            self.assertFalse(http.destinations or c.wg_ssh_once)
            read.assert_not_called()

    def test_untrusted_link_never_receives_credentials_or_downgrades(self):
        c = self.create(wg_http="on")
        router = self.peer.router
        name = "office.netcraze.link"
        router.owner.panels.create(router=router, kind="router", domain=name, status="online", checked_at=timezone.now())
        with router_pair(hostname=name) as (http, tls), patch("panel.wg_ssh.read_name") as read, patch(
                "panel.wg_transport.ssl.create_default_context", return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)):
            tick()
            c.refresh_from_db()
            self.assertEqual((c.status, c.wg_tls_pin), ("offline", "pending"))
            self.assertFalse(http.destinations or tls.requests)
            read.assert_not_called()

    def test_card_link_scope_and_ambiguity(self):
        self.create()
        router = self.peer.router
        owner = router.owner
        other = User.objects.create_user(username="other")
        other_router = owner.routers.create(name="other")

        def link(**kwargs):
            data = dict(router=router, kind="router", domain="office.keenetic.link",
                        status="online", checked_at=timezone.now())
            return kwargs.pop("owner", owner).panels.create(**{**data, **kwargs})

        link(owner=other)
        link(router=other_router)
        link(kind="extra")
        link(checked_at=None)
        link(status="offline")
        self.assertIsNone(wg_transport.linked_tls_name(self.peer))
        invalid = link(domain="invalid.example.org")
        self.assertIsNone(wg_transport.linked_tls_name(self.peer))
        invalid.delete()
        link()
        self.assertEqual(wg_transport.linked_tls_name(self.peer), "office.keenetic.link")
        link(domain="different.netcraze.link")
        self.assertIsNone(wg_transport.linked_tls_name(self.peer))

    def test_parser(self):
        for value in ("yes", "true"):
            self.assertEqual(wg_ssh.certificate_name(
                f"default-domain: {NAME}\ndefault-domain-certificate-valid: {value}".encode()), NAME)
        self.assertEqual(wg_ssh.certificate_name(json.dumps({"acme": {
            "ndns-domain": "studio.netcraze.link", "ndns-domain-acme": True,
            "ndns-domain-error": False}}).encode()), "studio.netcraze.link")
        for value in [NAME + ".example.org", NAME + ":443", NAME + "/path", NAME + "\ndefault-domain: " + NAME]:
            self.assertIsNone(wg_ssh.certificate_name(
                f"default-domain: {value}\ndefault-domain-certificate-valid: yes".encode()))
        self.assertIsNone(wg_ssh.certificate_name(f"default-domain: {NAME}".encode()))
        self.assertIsNone(wg_ssh.certificate_name(b"x" * 17000))
