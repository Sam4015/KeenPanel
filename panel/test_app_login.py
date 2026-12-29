"""Login tests use disposable local HTTP/WS servers, never real router passwords."""
import base64
import hashlib
import uuid
import re
import socket
from unittest.mock import patch

from aiohttp import ClientSession, web
from aiohttp.test_utils import TestServer
from asgiref.sync import async_to_sync
from django.test import TransactionTestCase, override_settings
from django.utils import timezone

from .models import LocalApp, ProxyGrant, ProxyOrigin, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY
from .wg_auth import LoginError, credentials
from .wg_proxy import AUTH, ENTRY, application, probe
from .wg_transport import app_target

PASSWORD = "private+&= password Ф"


@override_settings(**CONFIG)
class AppLoginTests(TransactionTestCase):
    def setUp(self):
        self.enterContext(patch("panel.wg_views.enqueue_checks"))
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = Router.objects.create(owner=self.owner, name="router")
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        self.peer = WireGuardPeer.objects.create(router=self.router, registered=True, public=KEY)
        self.path = f"/routers/{self.router.pk}/wg/apps/"
        self.data = {"name": "Other", "port": "4321", "scheme": "http", "login_mode": "basic",
                     "login": "test-user", "password": PASSWORD}

    def create(self, **overrides):
        data = {**self.data, **overrides}
        self.assertEqual(self.client.post(self.path + "add/", data, secure=True).status_code, 302)
        return self.peer.apps.select_related("peer__router__wireguardlease").get(port=data["port"])

    def ticket(self, app):
        response = self.client.post(f"{self.path}{app.pk}/open/", secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        self.assertNotContains(response, PASSWORD)
        html = response.content.decode()
        return (re.search('action="https://([^/]+)', html)[1],
                re.search('name="ticket" value="([^"]+)"', html)[1])

    def test_app_tickets_independent_of_missing_router_certificate_name(self):
        from .wg_setup import auto_profile
        from .wg_transport import SNI_REQUIRED
        from .models import Connection

        Connection.objects.create(**auto_profile(self.peer, {"auth_method": "digest", "username": "admin"}),
                                  status="offline", diagnostic_message=SNI_REQUIRED)
        with patch("panel.wg_ssh.read_name") as read:
            for name, port in [("AWG Manager", "2222"), ("HydraRoute", "2000")]:
                app = self.create(name=name, port=port)
                self.assertTrue(self.ticket(app)[1])
            read.assert_not_called()

    def test_only_new_managed_app_waits_for_first_health_result(self):
        app = self.create()
        self.peer.firewall_enabled = True
        self.peer.save()
        url = f"{self.path}{app.pk}/open/"
        options = dict(secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        opening = self.client.post(url, **options)
        self.assertContains(opening, "Ждём настройки доступа")
        self.assertContains(opening, self.path + "status/")
        self.assertContains(opening, "form.submit()", count=1)
        self.assertNotContains(opening, PASSWORD)
        app.checked_at = timezone.now()
        app.save()
        self.assertNotContains(self.client.post(url, **options), "Ждём настройки доступа")

    def test_entry_button_on_all_owner_pages_and_no_exposure_to_others(self):
        app = self.create(name="My service")
        path = f"{self.path}{app.pk}/open/"
        pages = ["/clients/", "/panels/", f"/routers/{self.router.pk}/"]
        for page in pages:
            response = self.client.get(page, secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
            self.assertContains(response, f'action="{path}"')
            self.assertContains(response, 'aria-label="Войти в My service через AmneziaWG, порт 4321')
            self.assertNotContains(response, 'disabled aria-describedby="reason-')
            self.assertNotContains(response, PASSWORD)
            self.assertNotContains(response, 'name="ticket"')
        self.assertFalse(ProxyGrant.objects.exists())
        with override_settings(WG_PROXY_DOMAIN=""):
            response = self.client.get("/clients/", secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
            self.assertContains(response, 'disabled aria-describedby="reason-')
            self.assertContains(response, "нужен HTTPS-прокси")
            self.assertEqual(self.client.post(path, secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"]).status_code, 400)
        self.client.force_login(User.objects.create_user(username="other"))
        for page in pages[:2]:
            response = self.client.get(page, secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
            self.assertNotContains(response, path)
            self.assertNotContains(response, "My service")

    def test_create_keep_rebind_remove_and_revoke(self):
        app = self.create()
        self.assertEqual(credentials(app), ("test-user", PASSWORD))
        encrypted = app.encrypted_credentials
        self.assertNotIn(PASSWORD, encrypted)
        self.assertNotIn("test-user", encrypted)
        self.ticket(app)
        url = f"{self.path}{app.pk}/"
        for page in [url, f"/routers/{self.router.pk}/"]:
            response = self.client.get(page, secure=True)
            for value in [encrypted, "test-user", PASSWORD]:
                self.assertNotContains(response, value)
        data = {**self.data, "name": "Changed", "login": "", "password": ""}
        self.assertEqual(self.client.post(url, data, secure=True).status_code, 302)
        app.refresh_from_db()
        self.assertEqual(app.encrypted_credentials, encrypted)
        self.assertFalse(ProxyGrant.objects.exists())
        for change in ({"login_mode": "awg"}, {"scheme": "https"}, {"port": "2222"}, {"login": "other"}):
            self.assertIn("password", self.client.post(url, {**data, **change}, secure=True).context["form"].errors)
        app.port = 5432
        with self.assertRaises(LoginError):
            credentials(app)
        self.client.post(url, {**self.data, "login_mode": "manual"}, secure=True)
        app.refresh_from_db()
        self.assertEqual(app.encrypted_credentials, "")
        self.assertEqual(app.login_mode, "manual")

    def test_input_validation_and_ownership(self):
        for change in ({"login": ""}, {"password": ""}, {"login": "a:b"}, {"login_mode": "unknown"},
                       {"port": "65536"}):
            response = self.client.post(self.path + "add/", {**self.data, **change}, secure=True)
            self.assertTrue(response.context["form"].errors)
            self.assertNotContains(response, "private+")
        self.assertFalse(LocalApp.objects.exists())
        app = self.create(port="65535")
        self.client.force_login(User.objects.create_user(username="other"))
        for path in (f"{app.pk}/", f"{app.pk}/open/", "add/"):
            self.assertEqual(self.client.post(self.path + path, self.data, secure=True).status_code, 404)

    @override_settings(WG_LAN_SLOTS=2)
    def test_lan_signin_http_and_websocket(self):
        app = self.create(lan_ip="192.168.1.1", login_mode="hydra", port="2000")
        async_to_sync(self.exercise)(app, *self.ticket(app))
        response = self.client.get(f"/routers/{self.router.pk}/", secure=True)
        self.assertContains(response, "http://192.168.1.1:2000")
        edit = f"{self.path}{app.pk}/"
        change = {**self.data, "port": "2000", "login_mode": "hydra", "login": "", "password": "", "lan_ip": ""}
        self.assertIn("password", self.client.post(edit, change, secure=True).context["form"].errors)
        app.lan_ip = ""
        with self.assertRaises(LoginError):
            credentials(app)
        with override_settings(WG_LAN_SLOTS=0):
            self.assertEqual(self.client.post(edit + "open/", secure=True).status_code, 400)

    @override_settings(WG_LAN_SLOTS=2)
    def test_lan_destinations_are_fixed_and_vpn_can_share_port(self):
        for addr in ("127.0.0.1", "169.254.169.254", "10.77.0.3", "192.168.1.2", "router.invalid"):
            response = self.client.post(self.path + "add/", {**self.data, "lan_ip": addr}, secure=True)
            self.assertIn("lan_ip", response.context["form"].errors)
        self.create()
        data = {**self.data, "lan_ip": "192.168.1.1"}
        self.assertEqual(self.client.post(self.path + "add/", data, secure=True).status_code, 302)
        self.assertEqual(self.peer.apps.count(), 2)
        self.assertEqual(self.client.post(self.path + "add/", data, secure=True).status_code, 200)

    @override_settings(WG_LAN_SLOTS=2)
    def test_peer_home_address_and_preset_specific_login(self):
        from .management.commands.check_status import normalize_interfaces
        from .wireguard import application_lan
        home = "172.20.44.254"
        rci = self.router.connections.create(wg_peer=self.peer, name="Office", method="vpn",
            endpoint="https://10.77.0.2:443", status="online",
            interfaces_data=normalize_interfaces({"interface": {
                "Bridge0": {"type": "Bridge", "address": home},
                "Bridge1": {"type": "Bridge", "address": "192.168.2.1"},
                "PPPoE0": {"type": "PPPoE", "address": "10.0.0.1"}}}))
        for preset, modes in [("awg", ["manual", "awg", "awg_entware"]), ("hydra", ["manual", "hydra"])]:
            page = self.client.get(self.path + "add/?preset=" + preset, secure=True)
            form = page.context["form"]
            self.assertEqual(form["lan_ip"].value(), home)
            self.assertEqual([k for k, _ in form.fields["login_mode"].choices], modes)
        data = dict(self.data, name="AWG Manager", port=2222, login_mode="awg_entware", lan_ip=home)
        url = self.path + "add/?preset=awg"
        with patch("panel.wg_views.enqueue") as queued:
            self.assertEqual(self.client.post(url, data, secure=True).status_code, 302)
            from .wg_views import reconcile_apps
            queued.assert_called_once_with(reconcile_apps, self.peer.pk, True)
        app = self.peer.apps.get()
        self.assertEqual(app_target(app), "http://" + home + ":2222")
        import json
        from .wireguard import inventory, reconcile
        with patch("panel.wireguard.socket.socket") as factory:
            sock = factory.return_value.__enter__.return_value
            sock.makefile.return_value.__enter__.return_value.readline.return_value = json.dumps(
                {"transport": "amneziawg-2.0", "public": KEY, "stats": {KEY: [0, 0, 0]}})
            reconcile(inventory())
            self.assertEqual(json.loads(sock.sendall.call_args.args[0])["app_lan"], {KEY: home})
            read = sock.makefile.return_value.__enter__.return_value.readline
            self.assertEqual(json.loads(sock.sendall.call_args.args[0])["transport"], "amneziawg-2.0")
            from .wireguard import HubError
            read.return_value = json.dumps({"public": KEY, "stats": {KEY: [0, 0, 0]}})
            with self.assertRaises(HubError):
                reconcile(inventory())
            self.assertEqual(read.call_count, 2)
            read.side_effect = ['{"error":"hub sync failed"}']
            with self.assertRaises(HubError):
                reconcile(inventory())
        edit = f"{self.path}{app.pk}/"
        self.assertNotContains(self.client.get(edit, secure=True), "HydraRoute")
        self.assertIn("login_mode", self.client.post(edit, dict(data, login_mode="hydra"),
                                                     secure=True).context["form"].errors)
        # Changing the home address never moves saved credentials.
        rci.interfaces_data = normalize_interfaces([{"id": "Home", "address": "10.66.2.1/24"}])
        rci.save()
        self.assertEqual(application_lan(self.peer), "10.66.2.1")
        with self.assertRaises(OSError):
            app_target(app)
        self.assertIn("password", self.client.post(edit, dict(data, lan_ip="10.66.2.1", login="", password=""),
                                                    secure=True).context["form"].errors)
        with patch("panel.wg_views.enqueue") as queued:
            self.assertEqual(self.client.post(edit + "delete/", {"confirm": "delete"}, secure=True).status_code, 302)
            queued.assert_called_once_with(reconcile_apps, self.peer.pk, True)
        for invalid in ("10.77.0.1", "127.0.0.1", "8.8.8.8", "169.254.169.254", "192.168.2.0/24"):
            rci.interfaces_data = [{"name": "Home", "ipv4": invalid}]
            self.assertEqual(application_lan(self.peer), "")
        rci.interfaces_data = [{"name": "Home", "ipv4": home}, {"name": "Bridge0", "ipv4": "10.66.2.1"}]
        self.assertEqual(application_lan(self.peer), "")

    def managed_card(self, home):
        self.peer.firewall_enabled = True
        self.peer.checked_at = self.peer.handshake = timezone.now()
        self.peer.save()
        self.card = f"/routers/{self.router.pk}/"
        return self.router.connections.create(wg_peer=self.peer, name="Office", method="vpn",
            endpoint="https://office.example.com:443", status="online",
            interfaces_data=[{"name": "Home", "rci_id": "Bridge0", "type": "Bridge", "ipv4": home}])

    def quick_options(self):
        page = self.client.get(self.path + "add/", secure=True)
        return [item["quick"] for item in page.context["app_choices"] if item["quick"]]

    @override_settings(WG_LAN_SLOTS=2)
    def test_hydra_quick_add_only_in_catalog_until_saved_and_again_after_delete(self):
        self.managed_card("172.22.9.254")
        card = self.client.get(self.card, secure=True)
        self.assertContains(card, f'href="{self.path}add/"')
        self.assertContains(card, "Пока нет добавленных приложений")
        for text in ("HydraRoute", "AWG Manager", 'name="quick_app"'):
            self.assertNotContains(card, text)
        page = self.client.get(self.path + "add/", secure=True)
        self.assertContains(page, 'action="?preset=hydra"')
        self.assertContains(page, 'href="?preset=hydra"')
        token = self.quick_options()[1]["token"]
        with patch("panel.wg_views.enqueue"):
            response = self.client.post(self.path + "add/?preset=hydra", {"quick_app": token}, secure=True)
            self.assertEqual(response.url, self.card + "#apps")
            card = self.client.get(self.card, secure=True)
            self.assertContains(card, "HydraRoute")
            self.assertNotContains(card, "AWG Manager")
            self.assertNotContains(card, 'name="quick_app"')
            page = self.client.get(self.path + "add/", secure=True)
            edit = f"{self.path}{self.peer.apps.get().pk}/"
            self.assertContains(page, f'href="{edit}"')
            self.assertNotContains(page, 'action="?preset=hydra"')
            self.client.post(edit + "delete/", {"confirm": "delete"}, secure=True)
        self.assertNotContains(self.client.get(self.card, secure=True), "HydraRoute")
        self.assertContains(self.client.get(self.path + "add/", secure=True), 'action="?preset=hydra"')

    @override_settings(WG_LAN_SLOTS=2)
    def test_quick_add_uses_approved_preset_once_without_credentials(self):
        from .wg_views import reconcile_apps
        self.managed_card("172.22.9.254")
        page = self.client.get(self.path + "add/", secure=True)
        self.assertContains(page, 'name="quick_app"', count=2)
        awg, hydra = [item["quick"] for item in page.context["app_choices"]]
        self.assertFalse(self.peer.apps.exists())
        url = self.path + "add/?preset=awg"
        data = dict(self.data, quick_app=awg["token"], lan_ip="10.8.8.8", login_mode="awg_entware")
        with patch("panel.wg_views.enqueue") as queued:
            result = self.client.post(url, data, secure=True)
            self.assertEqual(result.url, self.card + "#apps")
            self.client.post(url, data, secure=True)
            queued.assert_called_once_with(reconcile_apps, self.peer.pk, True)
        app = self.peer.apps.get()
        self.assertEqual((app.name, app.port, app.lan_ip, app.scheme, app.login_mode, app.encrypted_credentials),
                         ("AWG Manager", 2222, "172.22.9.254", "http", "manual", ""))
        self.assertEqual(self.quick_options(), [hydra])

    @override_settings(WG_LAN_SLOTS=2)
    def test_quick_add_requires_a_current_home_address_and_ownership(self):
        rci = self.managed_card("192.168.3.1")
        token = self.quick_options()[0]["token"]
        url = self.path + "add/?preset=awg"
        data = {"quick_app": token}
        self.client.post(self.path + "add/?preset=hydra", data, secure=True)
        for snapshot in ([], [{"name": "Home", "ipv4": "10.0.0.1"}]):
            rci.interfaces_data = snapshot
            rci.save()
            self.client.post(url, data, secure=True)
            if not snapshot:
                self.assertNotContains(self.client.get(self.path + "add/", secure=True), 'name="quick_app"')
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(url, data, secure=True).status_code, 404)
        self.assertFalse(self.peer.apps.exists())

    @override_settings(WG_LAN_SLOTS=0)
    def test_quick_add_tunnel_only_when_managed_and_online(self):
        self.managed_card("192.168.3.1")
        option = self.quick_options()[1]
        self.assertEqual(option["host"], self.peer.ip)
        self.peer.firewall_enabled = False
        self.peer.save()
        self.client.post(self.path + "add/?preset=hydra", {"quick_app": option["token"]}, secure=True)
        self.assertFalse(self.peer.apps.exists())
        self.assertNotContains(self.client.get(self.path + "add/", secure=True), 'name="quick_app"')

    def password_card(self, home="192.168.3.1"):
        from .secrets import encrypt_secret

        self.enterContext(patch("panel.wg_views.enqueue"))
        rci = self.managed_card(home)
        rci.username = "test-user"
        rci.password = "fernet$" + encrypt_secret(PASSWORD)
        rci.save()
        return rci

    @override_settings(WG_LAN_SLOTS=2)
    def test_quick_switch_uses_current_credentials_for_each_explicit_target(self):
        from .secrets import encrypt_secret

        rci = self.password_card()
        page = self.client.get(self.path + "add/", secure=True)
        self.assertContains(page, 'name="router_password"', count=2)
        self.assertNotRegex(page.content.decode(), r'name="router_password"[^>]* checked')
        self.assertNotContains(page, rci.password)
        self.assertNotContains(page, PASSWORD)
        for option in self.quick_options():
            url = self.path + "add/?preset=" + option["kind"]
            saved = self.client.post(url, {"quick_app": option["token"], "router_password": option["consent"]},
                                     secure=True)
            self.assertEqual(saved.status_code, 302)
            app = self.peer.apps.get(port=option["port"])
            self.assertEqual(app.login_mode, option["kind"])
            self.assertTrue(app.uses_router_password)
            self.assertNotIn(rci.password, app.encrypted_credentials)
            self.assertEqual(credentials(app), ("test-user", PASSWORD))
            async_to_sync(self.exercise)(app, *self.ticket(app))
        rci.password = "fernet$" + encrypt_secret("updated")
        rci.save()
        for app in LocalApp.objects.all():
            self.assertEqual(credentials(app), ("test-user", "updated"))
            app.port += 1
            with self.assertRaises(LoginError):
                credentials(app)
        rci.username = "replacement"
        rci.save()
        with self.assertRaises(LoginError):
            credentials(LocalApp.objects.first())

    def test_stale_cross_app_and_token_only_consent_are_rejected(self):
        rci = self.password_card()
        awg, hydra = self.quick_options()
        url = self.path + "add/?preset=awg"
        self.client.post(url, {"quick_app": awg["token"], "router_password": hydra["consent"]}, secure=True)
        rci.auth_method = "token"
        rci.save()
        self.assertNotContains(self.client.get(self.path + "add/", secure=True), 'name="router_password"')
        self.client.post(url, {"quick_app": awg["token"], "router_password": awg["consent"]}, secure=True)
        self.assertFalse(self.peer.apps.exists())

    @override_settings(WG_LAN_SLOTS=2)
    def test_compact_custom_app_prefers_confirmed_home_and_keeps_saved_settings(self):
        self.password_card("192.168.3.1")
        url = self.path + "add/?preset=custom"
        page = self.client.get(url, secure=True)
        form = page.context["form"]
        self.assertEqual((form["scheme"].value(), form["lan_ip"].value()), ("http", "192.168.3.1"))
        self.assertContains(page, 'name="router_password"', count=1)
        self.assertContains(page, "Использовать данные роутера")
        self.assertNotContains(page, PASSWORD)
        self.assertNotContains(page, "Любой порт от")
        self.assertNotRegex(page.content.decode(), r'name="router_password"[^>]* checked')
        self.assertContains(page, 'class="app-options" data-own-login>')
        self.assertContains(page, 'class="app-options">')
        data = {"name": "Demo", "scheme": "http", "port": "8088"}
        self.assertEqual(self.client.post(url, data, secure=True).status_code, 302)
        app = self.peer.apps.get()
        self.assertEqual((app.lan_ip, app.login_mode, app.encrypted_credentials), ("192.168.3.1", "manual", ""))
        self.assertEqual(self.client.post(url, dict(data, name="Other", scheme="https", lan_ip="",
                                                       router_password=form.consent), secure=True).status_code, 302)
        tunnel = self.peer.apps.get(lan_ip="")
        self.assertEqual(app_target(app), "http://192.168.3.1:8088")
        self.assertEqual(app_target(tunnel), f"https://{self.peer.ip}:8088")
        page = self.client.get(f"{self.path}{tunnel.pk}/", secure=True)
        saved = page.context["form"]
        self.assertEqual((saved["scheme"].value(), saved["lan_ip"].value()), ("https", ""))
        self.assertRegex(page.content.decode(), r'name="router_password"[^>]* checked')
        self.assertNotContains(page, PASSWORD)

    @override_settings(WG_LAN_SLOTS=2)
    def test_custom_app_without_verified_home_and_errors(self):
        url = self.path + "add/?preset=custom"
        page = self.client.get(url, secure=True)
        self.assertEqual(page.context["form"]["lan_ip"].value(), "")
        self.assertContains(page, "IP туннеля")
        self.assertNotContains(page, 'name="router_password"')
        failed = self.client.post(url, {"name": "Demo", "port": 8000, "login_mode": "web",
                                         "scheme": "http", "lan_ip": "127.0.0.1"}, secure=True)
        self.assertContains(failed, 'class="app-options" open>')
        self.assertContains(failed, 'data-own-login open>')
        self.assertFalse(self.peer.apps.exists())

    def shared_custom(self):
        url = self.path + "add/?preset=custom"
        form = self.client.get(url, secure=True).context["form"]
        self.assertTrue(form.consent)
        data = {"name": "Local service", "scheme": "http", "port": "8088", "lan_ip": ""}
        result = self.client.post(url, dict(data, router_password=form.consent), secure=True)
        self.assertEqual(result.status_code, 302)
        app = self.peer.apps.get()
        self.assertEqual(app.login_mode, "web")
        self.assertTrue(app.uses_router_password)
        return app, data

    def test_custom_switch_target_change_manual_and_independent_credentials(self):
        self.password_card()
        app, data = self.shared_custom()
        self.ticket(app)
        url = f"{self.path}{app.pk}/"
        page = self.client.get(url, secure=True)
        self.assertContains(page, 'autocomplete="off" checked')
        token = page.context["form"].consent
        invalid = self.client.post(url, dict(data, router_password=token, port=8000), secure=True)
        self.assertTrue(invalid.context["form"].errors)
        app.refresh_from_db()
        self.assertEqual(app.port, 8088)
        self.assertEqual(credentials(app), ("test-user", PASSWORD))
        self.assertEqual(self.client.post(url, dict(data, login_mode="manual"), secure=True).status_code, 302)
        app.refresh_from_db()
        self.assertEqual((app.login_mode, app.encrypted_credentials), ("manual", ""))
        self.assertFalse(ProxyGrant.objects.exists())
        stale = self.client.post(url, dict(data, router_password=token), secure=True)
        self.assertTrue(stale.context["form"].errors)
        app.refresh_from_db()
        self.assertFalse(app.uses_router_password)
        self.client.post(url, dict(data, login_mode="web", login="other", password="own"), secure=True)
        app.refresh_from_db()
        self.assertEqual(credentials(app), ("other", "own"))

    def test_clear_management_removes_sharing_and_grants(self):
        from .wg_views import clear_management

        self.password_card()
        app, _ = self.shared_custom()
        self.ticket(app)
        clear_management(self.peer)
        app.refresh_from_db()
        self.assertFalse(ProxyGrant.objects.exists())
        self.assertEqual((app.login_mode, app.encrypted_credentials), ("manual", ""))

    def test_standard_form_basic_and_manual_fallback_on_local_proxy(self):
        self.password_card()
        app, _ = self.shared_custom()
        for case in ("form", "basic", "external", "captcha", "widget", "signup", "change", "redirect", "denied", "javascript"):
            with self.subTest(case=case):
                async_to_sync(self.web_flow)(app, *self.ticket(app), case)

    async def web_flow(self, app, host, ticket, case):
        calls = []

        async def service(req):
            calls.append((req.method, req.path, req.headers.get("Authorization"), req.cookies))
            if req.method == "POST":
                self.assertEqual(req.path, "/login")
                self.assertEqual(req.cookies.get("state"), "nonce")
                self.assertEqual(dict(await req.post()), {"username": "test-user", "password": PASSWORD,
                                                          "csrf": "demo-token"})
                if case == "denied":
                    return web.Response(status=403)
                result = web.HTTPSeeOther("/")
                result.set_cookie("sid", "test-session", httponly=True)
                raise result
            if case == "basic":
                return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="panel"'}) if not calls[-1][2] else web.Response(text="OK")
            if case == "redirect":
                raise web.HTTPFound("https://outside.invalid/login")
            if req.cookies.get("sid") == "test-session":
                return web.Response(text="OK")
            if case == "javascript":
                return web.Response(text="<div></div>", content_type="text/html")
            action = {"external":"//elsewhere.invalid/login", "change":"/change-password"}.get(case, "/login")
            extra = {"captcha": '<input name="captcha">', "widget": '<div class="g-recaptcha"></div>',
                     "signup": '<button id="register">Register</button>'}.get(case, "")
            html = (f'<form method="post" action="{action}"><input type="hidden" name="csrf" value="demo-token">'
                    f'<input name="username"><input name="password" type="password">{extra}</form>')
            result = web.Response(text=html, content_type="text/html")
            result.set_cookie("state", "nonce")
            return result

        server = web.Application()
        server.router.add_route("*", "/{path:.*}", service)
        async with TestServer(server) as local, TestServer(application()) as gateway, ClientSession() as browser:
            class LocalDial(socket.socket):
                def connect(inner, dest):
                    self.assertEqual(dest, ("10.77.0.2", app.port))
                    return super().connect((local.host, local.port))

            headers = {"Host": host, "X-Forwarded-Proto": "https"}
            auth = dict(headers, Origin="https://" + CONFIG["WG_PANEL_HOST"])
            with patch("panel.wg_proxy.device_socket", side_effect=lambda *args: LocalDial()):
                entry = await browser.post(gateway.make_url(ENTRY), data={"ticket":ticket}, headers=auth)
                self.assertEqual(entry.status, 200)
                self.assertNotIn(PASSWORD, await entry.text())
                self.assertNotIn("test-session", str(entry.headers))
                self.assertIsNone(calls[0][2])
                self.assertEqual([x[1] for x in calls if x[0] == "POST"],
                                 ["/login"] if case in ("form", "denied") else [])
                self.assertTrue(all(x[2] is None for x in calls))
                if case in ("form", "basic"):
                    headers["Cookie"] = f"{AUTH}={entry.cookies[AUTH].value}"
                    result = await browser.get(gateway.make_url("/"), headers=headers)
                    self.assertEqual(await result.text(), "OK")
                    if case == "basic":
                        self.assertEqual(calls[-1][2], "Basic " + base64.b64encode(("test-user:"+PASSWORD).encode()).decode())

    def test_entware_denial_explains_the_reason_without_retry(self):
        app = self.create(login_mode="awg_entware")
        for failure in ("weak", "not-enabled", "limited", "denied"):
            async_to_sync(self.exercise)(app, *self.ticket(app), failure=failure)

    def test_server_login(self):
        for port, mode in enumerate(["basic", "awg", "awg_entware", "hydra"], 4120):
            with self.subTest(mode=mode):
                app = self.create(port=port, login_mode=mode)
                async_to_sync(self.exercise)(app, *self.ticket(app))

    @override_settings(WG_HTTP_ORIGINS=True)
    def test_server_login_with_certified_origins(self):
        for _ in range(4):
            ProxyOrigin.objects.create(host_id=uuid.uuid4())
        self.test_server_login()

    def test_reject_bad_login_response_and_external_redirect(self):
        app = self.create(login_mode="awg")
        for failure in ("redirect", "denied", "empty", "wrong-cookie", "bad-json"):
            with self.subTest(failure=failure):
                async_to_sync(self.exercise)(app, *self.ticket(app), failure=failure)

    def test_wrong_key_fails_before_network(self):
        app = self.create(login_mode="hydra")
        app.encrypted_credentials = "damaged"
        app.save()
        async_to_sync(self.exercise)(app, *self.ticket(app), failure="corrupt")

    async def exercise(self, app, host, ticket, failure=None):
        mode = app.login_mode
        requests = []
        transports = []
        login_path = "/login" if mode == "hydra" else "/api/auth/login"
        origin = "https://" + host

        async def service(req):
            transports.append(req.transport)
            requests.append((req.path, req.headers, req.cookies))
            if req.path == login_path:
                if failure == "redirect":
                    raise web.HTTPFound("http://10.77.0.3/deny")
                if failure in ("weak", "not-enabled", "limited"):
                    return web.json_response({"code": "WEAK_PASSWORD", "message": PASSWORD},
                                             status={"weak": 403, "not-enabled": 503, "limited": 429}[failure])
                if failure == "denied":
                    return web.Response(status=401, text=PASSWORD)
                if failure == "bad-json":
                    return web.Response(text=PASSWORD)
                if failure == "empty":
                    return web.json_response({"success": True})
                if mode == "hydra":
                    self.assertEqual(dict(await req.post()), {"login": "test-user", "password": PASSWORD})
                else:
                    self.assertEqual(await req.json(), {"login": "test-user", "password": PASSWORD,
                                                        "method": "entware" if mode == "awg_entware" else "router"})
                response = web.json_response({"success": True})
                if mode == "hydra":
                    response.set_cookie("sid", "hr-session", httponly=True)
                    response.set_cookie("csrf", "csrf-only")
                else:
                    response.set_cookie("other" if failure else "awg_session", "awg-secret", httponly=True)
                return response
            if req.path == "/ws":
                ws = web.WebSocketResponse()
                await ws.prepare(req)
                await ws.send_str("connected")
                await ws.close()
                return ws
            response = web.Response(text="panel")
            if req.path == "/api" and mode == "hydra":
                response.set_cookie("sid", "hr-renewed", httponly=True)
            return response

        server = web.Application()
        server.router.add_route("*", "/{path:.*}", service)
        async with TestServer(server) as local, TestServer(application()) as gateway, ClientSession() as browser:
            class LocalDial(socket.socket):
                def connect(inner, dest):
                    self.assertEqual(dest, (app.lan_ip or "10.77.0.2", app.port))
                    return super().connect((local.host, local.port))

            headers = {"Host": host, "X-Forwarded-Proto": "https"}
            auth = dict(headers, Origin="https://" + CONFIG["WG_PANEL_HOST"])
            def dial(*args):
                self.assertEqual(args, ("10.77.0.2",) if app.lan_ip else ())
                return LocalDial()

            with patch("panel.wg_proxy.device_socket", dial):
                self.assertTrue(await probe(app))
                self.assertEqual(len(requests), 1)
                self.assertNotIn("Authorization", requests.pop()[1])
                entry = await browser.post(gateway.make_url(ENTRY), data={"ticket": ticket}, headers=auth)
                text = await entry.text()
                for value in ["private+", "test-user", "hr-session", "awg-secret"]:
                    self.assertNotIn(value, text + str(entry.headers))
                self.assertEqual((await browser.post(gateway.make_url(ENTRY), data={"ticket": ticket},
                                                     headers=auth)).status, 403)
                if failure:
                    self.assertEqual(entry.status, 502)
                    if mode == "awg_entware":
                        self.assertIn({"weak": "слабый пароль", "limited": "ограничил",
                                       "not-enabled": "не может проверить", "denied": "отклонил"}[failure], text)
                    self.assertNotIn(AUTH, entry.cookies)
                    self.assertEqual(len(requests), 0 if failure == "corrupt" else 1)
                    return
                self.assertEqual(entry.status, 200)
                if mode == "hydra":
                    self.assertEqual(entry.cookies["csrf"].value, "csrf-only")
                    self.assertTrue(entry.cookies["csrf"]["secure"])
                self.assertEqual([r[0] for r in requests], [] if mode == "basic" else [login_path])
                if requests:
                    digest = hashlib.sha256(entry.cookies[AUTH].value.encode()).hexdigest()
                    grant = await ProxyGrant.objects.aget(digest=digest)
                    self.assertTrue(grant.encrypted_session)
                    self.assertNotIn("hr-session", grant.encrypted_session)
                    self.assertNotIn("awg-secret", grant.encrypted_session)
                    self.assertEqual(requests[0][1]["Origin"], f"http://{app.lan_ip or '10.77.0.2'}:{app.port}")
                headers.update({"Cookie": f"{AUTH}={entry.cookies[AUTH].value}; __Host-up-sid=fake",
                                "Authorization": "Basic wrong", "Origin": origin, "X-CSRF": "csrf-only"})
                self.assertEqual((await browser.get(gateway.make_url("/"), headers=headers)).status, 200)
                if mode != "basic":
                    self.assertIs(transports[-1], transports[-2])  # Login and first page.
                response = await browser.post(gateway.make_url("/api"), headers=headers)
                self.assertIsNot(transports[-1], transports[-2])  # Writes always start fresh.
                self.assertEqual(response.status, 200)
                self.assertNotIn("hr-renewed", str(response.headers))
                async with browser.ws_connect(gateway.make_url("/ws"), headers=headers) as ws:
                    self.assertEqual(await ws.receive_str(timeout=2), "connected")
                self.assertEqual([r[0] for r in requests[-3:]], ["/", "/api", "/ws"])
                for path, hdr, cookies in requests[-3:]:
                    if mode == "basic":
                        self.assertEqual(hdr["Authorization"],
                                         "Basic " + base64.b64encode(("test-user:" + PASSWORD).encode()).decode())
                    else:
                        self.assertNotIn("Authorization", hdr)
                        if mode == "hydra":
                            self.assertEqual(cookies["sid"], "hr-renewed" if path == "/ws" else "hr-session")
                            self.assertEqual(hdr["X-CSRF"], "csrf-only")
                        else:
                            self.assertEqual(cookies["awg_session"], "awg-secret")
