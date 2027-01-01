from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone

from . import firmware
from .models import Connection, FirmwareBatch, PanelEvent, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY


class FirmwareTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="demo")
        self.client.force_login(self.owner)
        self.a = self.device("Дом")
        self.b = self.device("Офис")
        self.catalog = self.enterContext(patch("panel.firmware.probe_firmware_update",
                                             return_value={"available": True, "version": "5.2.2"}))
        self.install = self.enterContext(patch("panel.firmware.request_firmware_update", return_value=True))
        self.version = self.enterContext(patch("panel.firmware.probe_connection", return_value=(True, "5.2.2")))

    def device(self, name, **options):
        router = Router.objects.create(owner=options.pop("owner", self.owner), name=name)
        return router.connections.create(name="RCI", method="direct", endpoint="https://router.invalid",
            status=options.pop("status", "online"), firmware="5.1.10",
            firmware_update_available=True, firmware_update_version="5.2.2", **options)

    def page(self):
        return self.client.get("/clients/", secure=True)

    def post(self, **payload):
        response = self.client.post("/clients/firmware/", payload, secure=True)
        self.assertRedirects(response, "/clients/?updates=1", fetch_redirect_response=False)

    def start(self):
        self.post(action="install", scope="all", approval=self.page().context["firmware"]["approval"],
                  confirm="install")
        return FirmwareBatch.objects.get(owner=self.owner)

    def step(self, batch):
        self.assertIsNotNone(batch.due)
        FirmwareBatch.objects.filter(pk=batch.pk).update(due=timezone.now())
        self.assertTrue(firmware.process_due())
        batch.refresh_from_db()

    def test_batch_deduplicates_and_waits_for_actual_version(self):
        self.a.router.connections.create(name="Other", method="direct", endpoint="https://backup.invalid",
            status="online", firmware_update_available=True, firmware_update_version="5.2.2")
        self.device("Offline", status="offline")
        self.device("Other account", owner=User.objects.create_user(username="another"))
        batch = self.start()
        self.assertEqual([item["pk"] for item in batch.items], [self.a.pk, self.b.pk])
        self.assertNotIn("router.invalid", str(batch.items))
        self.catalog.assert_not_called()
        self.install.assert_not_called()
        self.step(batch)
        self.assertEqual(batch.phase, "verify")
        self.assertFalse(firmware.process_due())
        self.version.side_effect = [(False, ""), (True, "5.1.10"), (True, "5.2.2"), (True, "5.2.2")]
        for _ in range(2):
            self.step(batch)
            self.assertEqual(batch.position, 0)
            self.assertEqual(self.install.call_count, 1)
        self.step(batch)
        self.assertEqual(batch.position, 1)
        self.assertEqual(batch.phase, "install")
        self.a.refresh_from_db()
        self.assertEqual(self.a.firmware, "5.2.2")
        self.assertFalse(self.a.router.connections.filter(firmware_update_available=True).exists())
        self.step(batch)
        self.step(batch)
        self.assertEqual(batch.phase, "done")
        self.assertIsNone(batch.due)
        self.assertEqual([args.args[0].pk for args in self.install.call_args_list], [self.a.pk, self.b.pk])
        self.assertTrue(PanelEvent.objects.filter(owner=self.owner, text__contains="Обновлено 2 из 2").exists())

    def test_install_requires_exact_approval_and_scope(self):
        token = self.page().context["firmware"]["approval"]
        self.post(action="install", scope="all", approval=token)
        self.post(action="install", scope=self.a.router_id, approval=token, confirm="install")
        self.post(action="install", confirm="install")
        self.b.firmware_update_version = "5.3"
        self.b.save()
        self.post(action="install", scope="all", approval=token, confirm="install")
        self.assertFalse(FirmwareBatch.objects.exists())
        self.install.assert_not_called()

    def test_single_install_and_duplicate_request_while_busy(self):
        entry = next(item for item in self.page().context["clients"] if item["router"] == self.b.router)
        self.post(action="install", scope=self.b.router_id, approval=entry["approval"], confirm="install")
        self.post(action="check", scope="all")
        with patch("panel.urls.request_router_reboot") as reboot:
            self.client.post(f"/routers/{self.a.router_id}/connections/{self.a.pk}/reboot/",
                             {"confirm": "reboot"}, secure=True)
            reboot.assert_not_called()
        batch = FirmwareBatch.objects.get()
        self.assertEqual(batch.phase, "install")
        self.step(batch)
        self.step(batch)
        self.install.assert_called_once_with(self.b)
        self.assertEqual(batch.phase, "done")

    def test_catalog_or_profile_change_prevents_install(self):
        batch = self.start()
        self.catalog.return_value = {"available": True, "version": "5.3"}
        self.step(batch)
        self.assertEqual(batch.phase, "stopped")
        self.a.refresh_from_db()
        self.assertEqual(self.a.firmware_update_version, "5.3")
        batch = self.start()
        Connection.objects.filter(pk=self.a.pk).update(endpoint="https://changed.invalid")
        self.step(batch)
        self.assertEqual(batch.phase, "stopped")
        self.install.assert_not_called()

    def test_timeout_does_not_repeat_or_advance(self):
        batch = self.start()
        self.step(batch)
        FirmwareBatch.objects.update(deadline=timezone.now())
        self.step(batch)
        self.assertEqual(batch.phase, "stopped")
        self.assertFalse(firmware.process_due())
        self.install.assert_called_once_with(self.a)

    def test_rejected_command_stops_queue(self):
        self.install.return_value = False
        batch = self.start()
        self.step(batch)
        self.assertEqual(batch.phase, "stopped")
        self.assertIsNone(batch.due)
        self.install.assert_called_once_with(self.a)

    def test_no_offers_manual_check_single_and_all(self):
        Connection.objects.update(firmware_update_available=None, firmware_update_version="")
        page = self.page()
        self.assertContains(page, 'data-filter="updates"')
        self.assertEqual(page.context["firmware"]["ready"], 0)
        self.post(action="check", scope=self.b.router_id)
        batch = FirmwareBatch.objects.get()
        self.step(batch)
        self.catalog.assert_called_once_with(self.b)
        poll = self.client.get("/clients/?firmware=1", secure=True, HTTP_ACCEPT="application/json").json()
        self.assertNotEqual(poll["firmware"], page.context["fw_revision"])
        self.assertEqual(self.page().context["firmware"]["ready"], 1)
        self.post(action="check", scope="all")
        batch.refresh_from_db()
        self.catalog.side_effect = [None, {"available": False, "version": ""}]
        self.step(batch)
        self.step(batch)
        self.assertEqual(batch.failures, 1)
        self.assertIsNone(batch.due)
        self.assertEqual(self.page().context["firmware"]["ready"], 0)
        self.install.assert_not_called()

    def test_daily_check_respects_cutoff_and_does_not_install(self):
        Connection.objects.filter(pk=self.a.pk).update(firmware_update_at=timezone.now())
        Connection.objects.filter(pk=self.b.pk).update(firmware_update_at=timezone.now() - timedelta(hours=25))
        self.device("Offline", status="offline")
        self.b.router.connections.create(name="Backup", method="direct", endpoint="https://backup.invalid",
                                         status="online")
        daily = list(firmware.daily_checks())
        self.assertEqual(len(daily), 1)
        with patch("panel.firmware.connections.close_all"):
            firmware.tick(iter(daily))
            firmware.tick(iter(daily))
        self.catalog.assert_called_once_with(self.b)
        self.assertFalse(list(firmware.daily_checks()))
        self.install.assert_not_called()

    @override_settings(**CONFIG)
    def test_amneziawg_install_uses_live_peer_and_stops_if_reassigned(self):
        WireGuardLease.objects.create(router=self.a.router, ip="10.77.0.2")
        peer = WireGuardPeer.objects.create(router=self.a.router, registered=True, public=KEY,
                                            checked_at=timezone.now(), handshake=timezone.now())
        self.a.wg_peer = peer
        self.a.endpoint = "http://10.77.0.2:80"
        self.a.method = "vpn"
        self.a.password = "test-router-secret"
        self.a.save()
        batch = self.start()
        self.assertEqual(len(batch.items), 2)
        self.assertNotIn("test-router-secret", str(batch.items))
        self.step(batch)
        self.install.assert_called_once_with(self.a)
        WireGuardLease.objects.filter(router=self.a.router).update(ip="10.77.0.3")
        self.step(batch)
        self.version.assert_not_called()
        self.assertEqual(batch.phase, "stopped")
