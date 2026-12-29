"""Owner-scoped removal of an individual connection from the client card."""
import uuid
from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone

from .models import Connection, ProxyGrant, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY
from .wg_firewall import peer_lock


@override_settings(**CONFIG)
class ConnectionDeleteTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = self.owner.routers.create(name="Дом")
        self.base = f"/routers/{self.router.pk}/"
        self.direct = self.router.connections.create(name="Дом", method="direct",
            endpoint="https://home.keenetic.pro", username="admin", password="lab-only")
        self.path = self.base + f"connections/{self.direct.pk}/delete/"

    def setup_wg(self):
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        self.peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True,
            firewall_enabled=True, firewall_http=True, firewall_message="Проверено")
        self.rci = self.router.connections.create(name="Дом", method="vpn", wg_peer=self.peer,
            endpoint="http://10.77.0.2:80", username="admin", password="lab-only")
        self.rci_path = self.base + f"connections/{self.rci.pk}/delete/"

    def setup_online_tunnel(self):
        self.setup_wg()
        self.direct.delete()
        self.peer.checked_at = self.peer.handshake = timezone.now()
        self.peer.save()
        self.rci.status = "online"
        self.rci.checked_at = timezone.now()
        self.rci.save()

    def diagnostics(self):
        page = self.client.get(self.base, secure=True)
        self.assertContains(page, 'data-live-tunnel', count=1)
        card = page.content.decode().split('<div class="wg-diagnostics">', 1)[1]
        summary, more = card.split('<details id="wg-technical">', 1)
        return summary, more, page.context["live"]["revision"]

    def test_diagnostics_keep_removal_and_management_out_of_the_summary(self):
        self.setup_online_tunnel()
        summary, more, _ = self.diagnostics()
        self.assertEqual(summary.count("Проверить сейчас"), 1)
        self.assertNotIn("Последний handshake", summary)
        self.assertNotIn("Проверить туннель", summary)
        technical, menu = more.split('<details class="wg-tools" id="wg-tools"', 1)
        self.assertIn("Последний handshake", technical)
        actions, removal = menu.split('<details id="wg-remove">', 1)
        for text in ("Удалить доступ RCI", "Удалить AmneziaWG"):
            self.assertNotIn(text, summary + technical + actions)
            self.assertIn(text, removal)
        self.assertIn('value="delete-rci"', removal)
        self.assertIn('data-modal="delete-tunnel"', removal)
        self.assertIn("Проверить туннель", actions)
        self.assertIn('id="wg-firewall"', actions)
        self.assertIn('id="wg-maintenance"', actions)

    def test_diagnostics_offer_recovery_when_only_tunnel_state_changes(self):
        self.setup_online_tunnel()
        _, _, healthy = self.diagnostics()
        self.peer.handshake -= timedelta(minutes=6)
        self.peer.save()
        summary, more, offline = self.diagnostics()
        self.assertNotEqual(healthy, offline)
        self.assertIn("Последний замер RCI", summary)
        self.assertIn("Проверить туннель", summary)
        self.assertNotIn('class="check"', summary)
        self.assertIn('class="check"', more)
        self.peer.enabled = False
        self.peer.save()
        summary, _, disabled = self.diagnostics()
        self.assertNotEqual(offline, disabled)
        self.assertIn("Включить туннель", summary)
        self.assertNotIn("Проверить туннель", summary)

    def test_diagnostics_offer_credentials_instead_of_retrying_refused_login(self):
        from .management.commands.check_status import WG_LOGIN_REFUSED

        self.setup_online_tunnel()
        self.rci.status = "offline"
        self.rci.diagnostic_message = WG_LOGIN_REFUSED
        self.rci.save()
        summary, _, _ = self.diagnostics()
        self.assertIn("Проверить логин и пароль", summary)
        self.assertNotIn("Проверить туннель", summary)
        self.assertNotIn('class="check"', summary)

    def test_only_selected_connection_goes_away_even_if_last(self):
        link = self.owner.panels.create(router=self.router, kind="router", domain="home.keenetic.pro")
        second = self.router.connections.create(name="Офис", endpoint="https://office.netcraze.link", method="direct")
        for path in (self.base, self.path.removesuffix("delete/")):
            page = self.client.get(path, secure=True)
            self.assertContains(page, f'action="{self.path}"', count=1)
            self.assertNotContains(page, "lab-only")
        for c in (self.direct, second):
            result = self.client.post(self.base + f"connections/{c.pk}/delete/",
                                      {"confirm": "delete-connection"}, secure=True, follow=True)
            self.assertNotContains(result, f'data-modal="delete-connection-{c.pk}"')
            self.assertTrue(Router.objects.filter(pk=self.router.pk, name="Дом").exists())
            self.assertTrue(self.owner.panels.filter(pk=link.pk).exists())
            if c == self.direct:
                self.assertEqual(self.router.connections.get(), second)
        self.assertContains(result, "Подключений пока нет")
        self.assertFalse(self.router.connections.exists())

    def test_post_confirmation_owner_and_router_are_required(self):
        self.assertEqual(self.client.get(self.path, secure=True).status_code, 405)
        for value in ("", "delete-client", "delete-rci"):
            self.assertEqual(self.client.post(self.path, {"confirm": value}, secure=True).status_code, 400)
        data = {"confirm": "delete-connection"}
        other = self.owner.routers.create(name="Другой")
        wrong = f"/routers/{other.pk}/connections/{self.direct.pk}/delete/"
        self.assertEqual(self.client.post(wrong, data, secure=True).status_code, 404)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(self.path, data, secure=True).status_code, 404)
        self.assertTrue(Connection.objects.filter(pk=self.direct.pk).exists())

    @patch("panel.wg_views.synchronize")
    def test_clear_rci_preserves_tunnel_app_and_direct_connection(self, sync):
        self.setup_wg()
        shortcut = self.peer.apps.create(name="Keenetic", scheme="http", port=80, login_mode="router")
        awg = self.peer.apps.create(name="AWG Manager", scheme="http", port=2222, lan_ip="192.168.1.1")
        for app in (shortcut, awg):
            ProxyGrant.objects.create(app=app, host_id=uuid.uuid4(), session_id=self.client.session.session_key,
                                      expires=timezone.now() + timedelta(minutes=5))
        page = self.client.get(self.base, secure=True)
        self.assertContains(page, f'action="{self.rci_path}"', count=1)
        self.assertContains(page, "Удалить доступ RCI")
        self.assertNotContains(page, "lab-only")
        for path in ("wg/access/?edit=login", "wg/rci/"):
            page = self.client.get(self.base + path, secure=True)
            self.assertNotContains(page, self.rci_path)
            self.assertNotContains(page, "Удалить доступ RCI")
            self.assertNotContains(page, "lab-only")
        response = self.client.post(self.rci_path, {"confirm": "delete-rci"}, secure=True, follow=True)
        self.assertContains(response, "Туннель AmneziaWG сохранён")
        self.assertNotContains(response, "Удалить доступ RCI")
        self.peer.refresh_from_db()
        self.assertTrue(self.peer.enabled and self.peer.registered)
        self.assertEqual(self.peer.public, KEY)
        self.assertFalse(self.peer.firewall_http or self.peer.firewall_enabled or self.peer.firewall_message)
        self.assertEqual(self.peer.apps.get(), awg)
        self.assertEqual(ProxyGrant.objects.get().app, awg)
        self.assertEqual(self.router.connections.get(), self.direct)
        self.client.post(self.base + "wg/access/", {
            "access": "password", "wg_username": "admin", "wg_password": "updated",
        }, secure=True)
        self.assertEqual(self.router.connections.get(wg_peer=self.peer).wg_tls_pin, "pending")
        sync.assert_not_called()

    def test_new_rules_block_a_stale_confirmation_until_revocation(self):
        self.setup_wg()
        data = {"confirm": "delete-rci"}
        self.assertEqual(self.client.post(self.rci_path, {"confirm": "delete-connection"}, secure=True).status_code, 400)
        self.peer.permits.create(label="KPW0123456789AB", device="Wireguard1", source="10.77.0.1",
                                 destination="192.168.1.1", port=2222)
        for enabled in (True, False):
            self.peer.firewall_enabled = enabled
            self.peer.save()
            page = self.client.get(self.base, secure=True)
            self.assertNotContains(page, self.rci_path)
            self.assertContains(page, "К правилам")
            self.client.post(self.rci_path, data, secure=True)
            self.assertEqual(self.peer.permits.count(), 1)
            self.assertTrue(self.router.connections.filter(pk=self.rci.pk).exists())

    def test_lock_and_pending_client_removal_protect_rci(self):
        self.setup_wg()
        with peer_lock(self.peer.ip):
            self.client.post(self.rci_path, {"confirm": "delete-rci"}, secure=True)
        self.assertTrue(self.router.connections.filter(pk=self.rci.pk).exists())
        self.peer.deleting = True
        self.peer.save()
        self.assertNotContains(self.client.get(self.base, secure=True), self.rci_path)
        self.client.post(self.rci_path, {"confirm": "delete-rci"}, secure=True)
        self.assertEqual(self.router.connections.count(), 2)
