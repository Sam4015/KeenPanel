from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone

from .client_summary import https_origin
from .models import Connection, PanelLink, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY
from .wireguard import HubError


@override_settings(**CONFIG)
class ClientInterfaceTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)

    def provision(self, router, operation):
        self.assertEqual(operation, "create")
        WireGuardLease.objects.create(router=router, ip="10.77.0.2")
        return WireGuardPeer.objects.create(router=router, public=KEY, registered=True)

    def test_overview_badges_follow_connection_and_tunnel_changes(self):
        def check(online, offline, unknown):
            page = self.client.get("/", secure=True)
            self.assertContains(page, f"{online} из {online + offline + unknown} онлайн")
            for label, count in (("Офлайн", offline), ("Нет данных", unknown)):
                if count:
                    self.assertContains(page, f"{label} · {count}", count=1)
                else:
                    self.assertNotContains(page, f"{label} ·")
            revision = self.client.get("/clients/", secure=True, HTTP_ACCEPT="application/json").json()["revision"]
            self.assertEqual(revision, page.context["inventory_revision"])
            return revision

        check(0, 0, 0)
        peer = self.provision(Router.objects.create(owner=self.owner, name="Home"), "create")
        direct = Router.objects.create(owner=self.owner, name="Office").connections.create(
            name="Direct", method="direct", endpoint="https://office.example.com", status="online")
        missing = check(1, 0, 1)
        direct.status = "offline"
        direct.save()
        self.assertNotEqual(missing, check(0, 1, 1))
        peer.checked_at = peer.handshake = timezone.now()
        peer.save()
        offline = check(1, 1, 0)
        peer.handshake -= timedelta(minutes=5)
        peer.save()
        self.assertNotEqual(offline, check(0, 2, 0))
        peer.handshake = timezone.now()
        peer.save()
        direct.status = "online"
        direct.save()
        check(2, 0, 0)

    def test_delete_uses_one_confirmation_for_all_clients(self):
        router = Router.objects.create(owner=self.owner, name="Lab")
        peer = self.provision(router, "create")
        url = f"/routers/{router.pk}/"
        for enabled in (False, True):
            peer.firewall_enabled = enabled
            peer.save()
            page = self.client.get(url, secure=True)
            self.assertContains(page, 'data-modal="client-delete"')
            self.assertContains(page, f'action="{url}delete/"', count=1)
            self.assertContains(page, 'name="confirm" value="delete-client"')
            self.assertContains(page, "Подтвердить удаление")
            self.assertNotContains(page, "Сначала удалите")
            self.assertEqual(self.client.post(url + "delete/", secure=True).status_code, 400)
            self.assertTrue(WireGuardPeer.objects.filter(pk=peer.pk, deleting=False).exists())
        self.client.force_login(User.objects.create_user(username="foreign"))
        response = self.client.post(url + "delete/", {"confirm": "delete-client"}, secure=True)
        self.assertEqual(response.status_code, 404)
        self.assertTrue(WireGuardPeer.objects.filter(pk=peer.pk, deleting=False).exists())

    def test_wireguard_setup_does_not_save_unrelated_https_fields(self):
        with patch("panel.urls.wireguard.synchronize", side_effect=self.provision):
            result = self.client.post("/routers/add/", {
                "via": "wg", "name": "Дача", "endpoint": "https://unused.example.org",
                "password": "do-not-save",
            }, secure=True)
        router = self.owner.routers.get()
        self.assertRedirects(result, f"/routers/{router.pk}/?setup=wg", fetch_redirect_response=False)
        self.assertFalse(router.connections.exists())
        self.assertFalse(PanelLink.objects.exists())
        page = self.client.get(result.url, secure=True)
        self.assertContains(page, "Скачать конфиг AmneziaWG 2.0", count=1)
        self.assertContains(page, "Проверить сейчас", count=1)
        self.assertNotContains(page, "do-not-save")
        with patch("panel.wg_views.synchronize"), patch("panel.wg_views.enqueue_checks") as enqueue:
            self.client.post(f"/routers/{router.pk}/wg/refresh/", secure=True)
            enqueue.assert_called_once_with(router.wg.pk)

    @override_settings(WG_ENDPOINT="")
    def test_no_hub_offers_https_only(self):
        page = self.client.get("/clients/", secure=True)
        self.assertNotContains(page, 'name="via" value="wg"')
        self.assertContains(page, 'name="via" value="https" checked')
        self.client.post("/routers/add/", {"via": "wg", "name": "Дача"}, secure=True)
        self.assertFalse(Router.objects.exists())

    def test_hub_failure_can_be_retried_on_same_client(self):
        with patch("panel.urls.wireguard.synchronize", side_effect=HubError("Сбой хаба")):
            page = self.client.post("/routers/add/", {"via": "wg", "name": "Дом"}, secure=True, follow=True)
        self.assertContains(page, "Сбой хаба")
        self.assertContains(page, "Создать AmneziaWG повторно")
        self.assertEqual(self.owner.routers.get().name, "Дом")

    @patch("panel.urls.refresh_connection", return_value=None)
    def test_token_setup_validation_and_manual_route(self, refresh):
        payload = dict(via="https", name="Офис", endpoint="https://office.example.com:8443",
                       username="unused", auth_method="token")
        page = self.client.post("/routers/add/", payload, secure=True)
        self.assertContains(page, "Введите токен доступа")
        self.assertContains(page, "data-retry")
        refresh.assert_not_called()
        result = self.client.post("/routers/add/", {**payload, "password": "private-token"}, secure=True)
        self.assertRedirects(result, "/clients/", fetch_redirect_response=False)
        c = Connection.objects.get()
        self.assertEqual((c.auth_method, c.username, c.method), ("token", "", "direct"))
        self.assertTrue(c.password.startswith("fernet$"))
        page = self.client.get(f"/routers/{c.router_id}/", secure=True)
        self.assertContains(page, 'href="https://office.example.com:8443/"')
        self.assertNotContains(page, "private-token")

    def test_multiple_connections_one_card_no_implicit_failover(self):
        router = self.owner.routers.create(name="Роман")
        peer = self.provision(router, "create")
        app = peer.apps.create(name="Keenetic", scheme="https", port=443, login_mode="router")
        peer.apps.create(name="AWG Manager", scheme="http", port=2222)
        old = timezone.now() - timedelta(hours=4)
        wg = router.connections.create(name=router.name, method="vpn", wg_peer=peer,
            endpoint="https://cert.example.org:443", status="offline", firmware="5.1.1",
            firmware_at=old, interfaces_data=[{"name": "WG0"}], interfaces_at=old)
        address = "roman.keenetic.pro"
        direct = router.connections.create(name="Дом", method="direct", endpoint=f"https://{address}",
            status="online", firmware="5.1.10", firmware_at=timezone.now(), uptime_seconds=0,
            interfaces_data=[{"name": "Ethernet0"}], interfaces_at=timezone.now())
        self.owner.panels.create(router=router, kind="router", domain=address)
        path = f"/routers/{router.pk}/"
        page = self.client.get(path, secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])
        self.assertTrue(page.context["partial"])
        self.assertEqual(page.context["firmware"], direct)
        self.assertEqual(page.context["uptime"], direct)
        self.assertEqual(page.context["interfaces"], direct)
        self.assertEqual([r["label"] for r in page.context["routes"]], ["AmneziaWG", "KeenDNS"])
        self.assertContains(page, f'action="{path}wg/apps/{app.pk}/open/"', count=1)
        self.assertContains(page, 'data-route="1" hidden')
        self.assertContains(page, "data-route-select", count=1)
        self.assertContains(page, "Проверить сейчас", count=1)
        self.assertNotContains(page, "cert.example.org")
        self.assertEqual(self.client.get(path, {"interfaces": wg.pk}, secure=True).context["interfaces"], wg)
        stranger = User.objects.create_user(username="other")
        other = stranger.routers.create(name="Private").connections.create(name="other")
        self.assertEqual(self.client.get(path, {"interfaces": other.pk}, secure=True).context["interfaces"], direct)
        self.assertEqual(self.client.get("/", secure=True).context["active_count"], 1)
        self.client.force_login(stranger)
        self.assertEqual(self.client.get(path, secure=True).status_code, 404)
        self.assertNotContains(self.client.get("/clients/", secure=True), address)

    def test_only_plain_https_origins_are_offered(self):
        for endpoint in ("https://user:passwd@example.org", "https://example.org/path",
                         "http://example.org", "https://example.org/?token=a", "https://example.org:99999"):
            self.assertEqual(https_origin(Connection(method="direct", endpoint=endpoint)), "")

    def test_standalone_settings_do_not_reuse_a_clients_domain(self):
        router = self.owner.routers.create(name="Лаборатория")
        for host in ("one.example.org", "two.example.org"):
            self.owner.panels.create(router=router, kind="router", domain=host)
        page = self.client.get("/panels/edit/", secure=True)
        self.assertNotContains(page, 'value="two.example.org"')
        self.assertNotContains(page, 'value="one.example.org"')
        self.client.post("/panels/edit/", {"router": "other.example.org", "extra": ""}, secure=True)
        self.assertEqual(self.owner.panels.filter(router=router).count(), 2)
        self.assertEqual(self.owner.panels.get(router=None).domain, "other.example.org")

    def test_https_login_is_recognized_by_installed_hub_activators(self):
        # scripts/activate-hub.py and deployed copies check the asset prefix on /login/.
        self.client.logout()
        page = self.client.get("/login/", secure=True)
        self.assertContains(page, "panel/app.css?v=wireguard-")
        self.assertContains(page, 'name="username"')
        self.assertContains(page, 'name="password"')

    def test_fast_list_filters_count_clients_and_hide_empty_states(self):
        router = self.owner.routers.create(name="Дом")
        peer = self.provision(router, "create")
        peer.handshake = peer.checked_at = timezone.now()
        peer.save()
        page = self.client.get("/clients/", secure=True)
        self.assertContains(page, 'data-filter="online"')
        for key in ("unknown", "offline", "updates"):
            self.assertNotContains(page, f'data-filter="{key}"')
        self.assertContains(page, "VPN онлайн")
        self.assertEqual(page.context["clients"][0]["last_check"], peer.checked_at)
        self.assertContains(page, f'href="/routers/{router.pk}/wg/access/"')
        self.assertNotContains(page, 'value="reboot"')
        self.assertNotContains(page, '>Карточка')

        empty = self.owner.routers.create(name="Новый")
        offline = self.owner.routers.create(name="Дача")
        for i in range(2):
            offline.connections.create(name=f"Маршрут {i}", endpoint=f"https://example{i}.org",
                method="direct", status="offline", firmware_update_available=True, firmware_update_version="5.1.11")
        page = self.client.get("/clients/", secure=True)
        self.assertEqual(page.context["update_count"], 1)
        self.assertEqual({key: count for key, _, count in page.context["status_filters"]},
                         {"online": 1, "offline": 1, "unknown": 1})
        self.assertContains(page, 'data-has-update', count=1)
        self.assertContains(page, 'value="update"', count=2)
        self.assertContains(page, 'value="reboot"', count=2)
        self.assertContains(page, f'href="/routers/{empty.pk}/?edit=access"')
        self.assertContains(page, 'data-modal="manage-', count=3)
        self.assertNotContains(page, "Удалить клиента")

    def test_router_dialog_navigation_prepares_only_the_requested_dialog_before_paint(self):
        router = self.owner.routers.create(name="Офис")
        path = f"/routers/{router.pk}/"
        for edit, target in (("client", "client-rename-dialog"), ("access", "add-channel")):
            with self.subTest(edit=edit):
                page = self.client.get(path, {"edit": edit}, secure=True)
                self.assertContains(page, 'href="#initial-client-dialog" blocking="render"')
                self.assertContains(page, ' data-auto-edit', count=1)
                html = page.content.decode()
                self.assertLess(html.index(f'id="{target}" data-auto-edit'), html.index('id="initial-client-dialog"'))
        page = self.client.get(path, secure=True)
        self.assertNotContains(page, 'initial-client-dialog')
        self.assertNotContains(page, ' data-auto-edit')

    def test_configured_tunnel_has_one_settings_link(self):
        router = self.owner.routers.create(name="Дом")
        peer = self.provision(router, "create")
        router.connections.create(name="Дом", method="vpn", wg_peer=peer,
                                  endpoint="https://router.example.org", status="online")
        base = f"/routers/{router.pk}/"
        page = self.client.get("/clients/", secure=True)
        self.assertContains(page, f'href="{base}?edit=client"', count=1)
        self.assertNotContains(page, f'href="{base}wg/access/"')
        self.assertContains(page, 'class="online-label"')
        self.assertContains(page, 'class="check-label">Проверить</span>')
        self.assertContains(page, 'aria-label="Проверить сейчас · Дом"')
        self.assertContains(page, 'value="reboot"')

    @patch("panel.urls.probe_firmware_update")
    @patch("panel.urls.request_router_reboot", return_value=True)
    def test_client_menu_links_and_confirmation(self, reboot, probe):
        router = self.owner.routers.create(name="Офис")
        c = router.connections.create(name="Офис", endpoint="https://office.example.org",
            method="direct", status="online", device_model="Viva", firmware_update_available=True)
        base = f"/routers/{router.pk}/"
        path = base + f"connections/{c.pk}/"
        page = self.client.get("/clients/", secure=True)
        self.assertContains(page, f'href="{base}"', count=1)
        self.assertContains(page, f'href="{base}?edit=client"')
        self.assertContains(page, f'href="{path}"')
        self.assertContains(page, f'action="{path}firmware/check/"')
        self.assertContains(page, f'action="{path}reboot/"')
        self.assertContains(page, "Связь прервётся на время перезапуска")
        self.assertContains(page, 'data-client="Офис Viva"')
        for action in ("update", "reboot"):
            result = self.client.post(path + action + "/", {"return_to": "clients"}, secure=True)
            self.assertRedirects(result, "/clients/", fetch_redirect_response=False)
        probe.assert_not_called()
        reboot.assert_not_called()
        result = self.client.post(path + "reboot/", {"return_to": "clients", "confirm": "reboot"}, secure=True)
        self.assertRedirects(result, "/clients/", fetch_redirect_response=False)
        reboot.assert_called_once_with(c)
