"""Integration with the isolated AmneziaWG hub and local Keenetic HTTP/TLS fixture."""
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone

from .management.commands.check_status import WG_LOGIN_REFUSED, refresh_connection
from .management.commands.wg_onboard import tick
from .models import Connection, Router, User, WireGuardLease, WireGuardPeer
from .test_wg_https import tls_router
from .test_wireguard import CONFIG, SERVER
from .wg_onboarding import login_lock
from .wg_transport import HTTP_DENIED, HTTPPolicyDenied, SNI_REQUIRED


@override_settings(**CONFIG)
class OnboardingTests(TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(KEEN_WG_LOCK=Path(folder) / "lock"))
        self.hub = self.enterContext(patch("panel.wireguard.reconcile", side_effect=lambda peers: {
            "public": SERVER, "stats": {p.public: (0, 0, 0) for p in peers}}))
        self.firewall = self.enterContext(patch("panel.wg_firewall.reconcile", return_value="OK"))
        self.client.force_login(User.objects.create_user(username="owner"))
        self.form = dict(via="wg", name="Офис", wg_start="managed", wg_http="on",
                         wg_username="admin", wg_password="test-password")
        self.edits = dict(access="password", wg_username="admin", wg_password="updated")

    def create(self, online=True):
        self.assertEqual(self.client.post("/routers/add/", self.form, secure=True).status_code, 302)
        self.peer = WireGuardPeer.objects.get()
        self.path = f"/routers/{self.peer.router_id}/"
        self.access = self.path + "wg/access/"
        if online:
            self.peer.handshake = self.peer.checked_at = timezone.now()
            self.peer.save()

    def test_editor_and_plain_addresses_for_new_and_existing_clients(self):
        self.create(False)
        card = self.client.get(self.path, secure=True)
        self.assertContains(card, f'<div><small>VPN IP</small><strong>{self.peer.ip}</strong></div>')
        self.assertNotContains(card, '<small>LAN IP</small>')
        self.assertNotContains(card, 'data-copy-ip')
        self.peer.handshake = self.peer.checked_at = timezone.now()
        self.peer.save()
        with tls_router():
            tick()
            self.assertTrue(Connection.objects.get().wg_quick_login)
            self.assertEqual(self.client.post(self.access, self.edits, secure=True).status_code, 302)
            self.assertTrue(Connection.objects.get().wg_quick_login)
        home = {"name": "Home", "rci_id": "Bridge0", "type": "Bridge", "ipv4": "172.20.14.5/24"}
        Connection.objects.update(interfaces_data=[home])
        card = self.client.get(self.path, secure=True)
        self.assertContains(card, '<div><small>LAN IP</small><strong>172.20.14.5</strong></div>')
        self.assertNotContains(card, 'data-copy-ip')
        self.assertNotContains(card, 'href="#i-copy"')
        self.assertContains(card, f'href="{self.access}?edit=login"', count=1)
        self.assertNotContains(card, "Изменить настройки")
        self.assertNotContains(card, "Проверить HTTPS вручную")
        self.assertNotContains(card, "Управление работает. Ничего менять не нужно.")
        self.assertRedirects(self.client.get(self.access, secure=True), self.path + "?edit=client",
                             fetch_redirect_response=False)
        Connection.objects.update(interfaces_data=[home, dict(home, ipv4="10.1.1.1")])
        self.assertNotContains(self.client.get(self.path, secure=True), "<small>LAN IP</small>")

    def test_one_shared_snapshot_and_immediate_login_without_open_card(self):
        self.create(False)
        tick()
        self.hub.assert_called_once()
        WireGuardPeer.objects.update(checked_at=timezone.now()-timedelta(seconds=4))
        self.hub.side_effect = lambda peers: {
            "public": SERVER, "stats": {p.public: (int(timezone.now().timestamp()), 1, 2) for p in peers}}
        with tls_router() as server:
            call_command("wg_onboard", once=True)
            count = len(server.requests)
            tick()
            self.assertEqual(len(server.requests), count)
        self.assertEqual(self.hub.call_count, 2)
        c = Connection.objects.get()
        self.assertEqual(c.status, "online")
        self.assertIsNone(c.wg_setup_started)
        self.firewall.assert_called_once()
        self.assertContains(self.client.get(self.path, secure=True), "Открыть Keenetic")

    def test_new_client_without_history_starts_first_login_at_online_even_for_late_import(self):
        self.create(False)
        Connection.objects.update(wg_setup_started=timezone.now()-timedelta(days=1))
        with tls_router(plain=True) as server:
            server.unreachable = {(self.peer.ip, 443)}
            tick()
            self.assertFalse(server.destinations)
            WireGuardPeer.objects.update(handshake=timezone.now(), checked_at=timezone.now())
            tick()
            c = Connection.objects.get()
            self.assertEqual((c.status, c.endpoint), ("online", f"http://{self.peer.ip}:80"))
            self.assertIsNone(c.wg_setup_started)
            server.destinations.clear()
            tick()
            call_command("wg_check")
            self.assertFalse(server.destinations)

    def test_network_retries_are_bounded_and_do_not_spend_certificate_budget(self):
        self.create()
        with tls_router(plain=True) as server:
            server.unreachable = {(self.peer.ip, 443), (self.peer.ip, 80)}
            for index, delay in enumerate((15, 45, 120), 1):
                tick()
                c = Connection.objects.get()
                self.assertEqual(c.wg_retries, index)
                self.assertAlmostEqual((c.wg_retry_at-timezone.now()).total_seconds(), delay, delta=2)
                self.assertContains(self.client.get(self.path, secure=True), "Повторим автоматически")
                tick()
                self.assertEqual(len(server.destinations), index * 2)
                Connection.objects.update(wg_retry_at=timezone.now()-timedelta(seconds=1))
            tick()
            tick()
            self.assertEqual(len(server.destinations), 8)
            self.assertFalse(server.requests)
        c = Connection.objects.get()
        self.assertIsNone(c.wg_retry_at)
        self.assertIsNone(c.wg_setup_started)
        self.assertEqual(c.wg_https_misses, 0)
        self.assertContains(self.client.get(self.path, secure=True), "Проверить повторно")

    @override_settings(WG_LAN_SLOTS=2, WG_LAN_IP="192.168.1.1")
    def test_app_after_http_policy_change_resumes_setup_then_checks_service(self):
        from .test_wg_upgrade import NAME, router_pair
        from .wg_transport import SNI_HTTP_DENIED
        self.create()
        Connection.objects.update(status="offline", diagnostic_message=SNI_HTTP_DENIED,
                                  wg_setup_started=None, checked_at=timezone.now())
        data = dict(name="HydraRoute", scheme="http", login_mode="manual", port="2000")
        with router_pair() as (http, tls), patch("panel.wg_ssh.read_name") as ssh, patch(
                "panel.wg_health.enqueue_checks") as checks:
            page = self.client.post(self.path + "wg/apps/add/", data, secure=True)
            self.assertEqual(page.status_code, 302)
            self.assertTrue(Connection.objects.get().wg_setup_started)
            tick()
            c = Connection.objects.get()
            self.assertEqual((c.status, c.endpoint), ("online", f"https://{NAME}:443"))
            self.assertIn("/rci/show/acme", [path for path, _ in http.requests])
            self.firewall.assert_called_once()
            self.assertIsNotNone(self.firewall.call_args.kwargs["opener"])
            checks.assert_called_once_with(self.peer.pk)
            ssh.assert_not_called()
            self.assertEqual(self.peer.apps.get().port, 2000)
            count = len(tls.requests)
            self.client.post(self.path + "wg/apps/add/", dict(data, name="AWG Manager", port=2222), secure=True)
            tick()
            self.assertEqual(len(tls.requests), count)

    def test_new_app_does_not_override_auth_errors_or_http_opt_out(self):
        from .wg_setup import resume_sni
        from .wg_transport import SNI_HTTP_DENIED
        self.create()
        for detail, http, ssh in [(WG_LOGIN_REFUSED, True, ""), (SNI_HTTP_DENIED, False, ""),
                                  (SNI_HTTP_DENIED, True, "auth")]:
            Connection.objects.update(status="offline", diagnostic_message=detail, wg_auto_http=http,
                                      wg_setup_started=None, checked_at=timezone.now(), wg_ssh_result=ssh)
            self.assertFalse(resume_sni(WireGuardPeer.objects.get()))
            self.assertIsNone(Connection.objects.get().wg_setup_started)

    def test_password_correction_keeps_authorized_fallback_and_validates_before_save(self):
        self.create()
        with tls_router(plain=True) as server:
            server.unreachable = {(self.peer.ip, 443)}
            server.expected_login = {"invalid": True}
            tick()
            c = Connection.objects.get()
            self.assertEqual(c.diagnostic_message, WG_LOGIN_REFUSED)
            count = len(server.requests)
            tick()
            self.assertEqual(len(server.requests), count)
            self.assertEqual(self.client.post(self.access, self.edits, secure=True).status_code, 200)
            self.assertEqual(Connection.objects.get().password, c.password)
            server.expected_login = None
            self.assertEqual(self.client.post(self.access, self.edits, secure=True).status_code, 302)
            c.refresh_from_db()
            self.assertEqual(c.endpoint, f"http://{self.peer.ip}:80")
            self.assertEqual(c.status, "online")
            self.assertFalse(c.wg_quick_login)
            server.destinations.clear()
            self.assertEqual(self.client.post(self.access, self.edits, secure=True).status_code, 302)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 80)})

    def test_forbidden_and_stale_tasks_never_retry_credentials(self):
        self.create()
        queued = Connection.objects.select_related("wg_peer").get()
        with patch("panel.wg_transport.initial_tls", side_effect=TimeoutError()), patch(
                "panel.wg_transport.http_challenge", side_effect=HTTPPolicyDenied(HTTP_DENIED)) as challenge:
            with login_lock(self.peer.pk):
                tick()
                challenge.assert_not_called()
            tick()
            tick()
            refresh_connection(queued)
            challenge.assert_called_once()
        self.assertIsNone(Connection.objects.get().wg_retry_at)

    def test_verified_profile_survives_bad_manual_settings(self):
        self.create()
        with tls_router():
            tick()
        c = Connection.objects.get()
        with tls_router(plain=True) as server:
            server.expected_login = {"invalid": True}
            page = self.client.post(self.path + "wg/rci/", dict(scheme="http", internal="on", port=80,
                auth_method="digest", username="admin", password="incorrect"), secure=True)
        self.assertContains(page, "Старые настройки сохранены")
        saved = Connection.objects.get()
        self.assertEqual((saved.endpoint, saved.password, saved.wg_tls_pin), (c.endpoint, c.password, c.wg_tls_pin))
        self.assertFalse(saved.wg_peer.firewall_http)

    @override_settings(WG_LAN_SLOTS=1)
    def test_capacity_checked_on_open_and_allocation_rollback(self):
        self.create(False)
        self.assertIn("мест", self.client.get("/routers/add/?capacity=1", secure=True).json()["hint"])
        page = self.client.post("/routers/add/", {**self.form, "name": "Дом"}, secure=True)
        self.assertContains(page, "Нет свободных мест")
        self.assertNotContains(page, "test-password")
        self.assertEqual(Router.objects.count(), 1)
        self.assertEqual(WireGuardLease.objects.count(), 1)

    def test_revision_tracks_change_of_advice_without_status_change(self):
        self.create()
        url = self.path + "wg/apps/status/"
        Connection.objects.update(status="offline", diagnostic_message=SNI_REQUIRED)
        first = self.client.get(url, secure=True).json()["live"]
        Connection.objects.update(diagnostic_message=WG_LOGIN_REFUSED)
        second = self.client.get(url, secure=True).json()["live"]
        self.assertNotEqual(first["revision"], second["revision"])
        self.assertEqual((first["step"], second["step"]), ("name", "password"))
