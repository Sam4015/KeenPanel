"""Deleted profiles and a newly issued tunnel, using real local TLS and a simulated hub."""
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone

from .management.commands.check_status import refresh_connection
from .management.commands.wg_onboard import resume_rejoins, tick
from .models import Connection, Router, RouterCertificate, User, WireGuardPeer
from .secrets import decrypt_secret
from .test_wg_https import tls_router
from .test_wg_upgrade import NAME
from .test_wireguard import CONFIG, SERVER
from .wg_rejoin import recall, seal, unpack
from .wg_transport import SNI_HTTP_DENIED
from .wireguard import expire_leases, HubError


@override_settings(**CONFIG, WG_LAN_SLOTS=4, WG_LAN_IP="192.168.1.1")
class RejoinTests(TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(KEEN_WG_LOCK=Path(tmp) / "hub.lock"))
        self.hub = self.enterContext(patch("panel.wireguard.reconcile", side_effect=lambda peers: {
            "public": SERVER, "stats": {p.public: (0, 0, 0) for p in peers}}))
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.endpoint = f"https://{NAME}:443"

    def add(self, name="Дача"):
        data = {"name": name, "via": "wg", "wg_start": "managed", "wg_username": "admin",
                "wg_password": "new-password", "wg_http": "on"}
        self.client.post("/routers/add/", data, secure=True)
        self.peer = WireGuardPeer.objects.get()
        self.peer.handshake = self.peer.checked_at = timezone.now()
        self.peer.save()
        self.path = f"/routers/{self.peer.router_id}/"
        return self.peer.rci

    def forget(self, keep=True):
        data = {"confirm": "delete-client"}
        if keep:
            data["keep_certificate"] = "yes"
        return self.client.post(self.path + "delete/", data, secure=True)

    def retire(self, keep=True):
        old = self.add()
        old.endpoint, old.wg_tls_pin = self.endpoint, ""
        old.save()
        refresh_connection(old)
        old.refresh_from_db()
        self.assertEqual(old.status, "online")
        self.assertTrue(old.wg_tls_identity)
        self.old_ip, self.old_key = old.wg_peer.ip, old.wg_peer.public
        self.assertContains(self.client.get(self.path, secure=True), 'name="keep_certificate"')
        self.forget(keep)
        self.assertFalse(Connection.objects.exists() or Router.objects.exists() or WireGuardPeer.objects.exists())
        return old

    def test_password_retry_uses_the_same_verified_name_as_first_handshake(self):
        with tls_router(require_sni=True, hostname=NAME) as server:
            self.retire()
            new = self.add("Под другим именем")
            server.expected_login = {"invalid": True}
            tick()
            new.refresh_from_db()
            self.assertIn("401", new.diagnostic_message)
            original = new.password
            server.destinations.clear()
            data = dict(access="password", wg_username="admin", wg_password="corrected")
            url = self.path + "wg/access/"
            self.assertContains(self.client.post(url, data, secure=True), "HTTP 401")
            new.refresh_from_db()
            self.assertEqual(new.password, original)
            self.assertTrue(RouterCertificate.objects.exists())
            server.expected_login = None
            self.assertEqual(self.client.post(url, data, secure=True).status_code, 302)
            new.refresh_from_db()
            self.assertEqual((new.status, new.endpoint, new.wg_tls_pin), ("online", self.endpoint, ""))
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            self.assertFalse(RouterCertificate.objects.exists())
            self.assertEqual(decrypt_secret(new.password.removeprefix("fernet$")), "corrected")

    def test_repeat_new_ip_new_keys_no_http_and_one_use(self):
        with tls_router(require_sni=True, hostname=NAME) as server:
            old = self.retire()
            record = RouterCertificate.objects.get()
            self.assertNotIn(NAME, record.sealed)
            data = decrypt_secret(record.sealed)
            self.assertIn(NAME, data)
            for value in ("Дача", "admin", "new-password", old.password, self.old_key):
                self.assertNotIn(value, data)
            new = self.add("ДАЧА")
            self.assertNotEqual(self.old_ip, new.wg_peer.ip)
            self.assertNotEqual(self.old_key, new.wg_peer.public)
            server.destinations.clear()
            tick()
            new.refresh_from_db()
            self.assertEqual((new.status, new.endpoint, new.wg_tls_pin), ("online", self.endpoint, ""))
            self.assertTrue(new.wg_tls_identity)
            self.assertEqual(set(server.destinations), {(new.wg_peer.ip, 443)})
            self.assertFalse(RouterCertificate.objects.exists())

    def test_renamed_router_logs_in_on_first_handshake_without_card_and_only_once(self):
        with tls_router(require_sni=True, hostname=NAME) as server:
            self.retire()
            new = self.add("Под другим именем")
            server.requests.clear()
            server.destinations.clear()
            tick()
            tick()
            new.refresh_from_db()
            self.assertEqual((new.status, new.endpoint, new.wg_tls_pin), ("online", self.endpoint, ""))
            self.assertEqual(set(server.destinations), {(new.wg_peer.ip, 443)})
            self.assertEqual(sum(p == "/auth" for p, _ in server.requests), 2)
            self.assertFalse(RouterCertificate.objects.exists())
            self.assertIsNone(new.wg_setup_started)
            self.assertTrue(new.wg_tls_identity)

    def test_stalled_renamed_router_gets_one_automatic_check_after_upgrade(self):
        with tls_router(require_sni=True, hostname=NAME) as server:
            self.retire()
            new = self.add("Изменили название")
            Connection.objects.update(wg_setup_started=None, status="offline", diagnostic_message=SNI_HTTP_DENIED,
                                      checked_at=timezone.now())
            server.requests.clear()
            page = self.client.get(self.path, secure=True)
            for label in ("Сверить и подключить", "Выбрать файл роутера", "Проверить локальный адрес"):
                self.assertNotContains(page, label)
            self.assertEqual(resume_rejoins(), 1)
            self.assertEqual(resume_rejoins(), 0)
            self.assertFalse(server.requests)
            tick()
            new.refresh_from_db()
            self.assertEqual((new.status, new.endpoint), ("online", self.endpoint))
            self.assertEqual(resume_rejoins(), 0)

    def test_stalled_profile_with_duplicate_label_waits_for_current_hub_snapshot(self):
        with tls_router(require_sni=True, hostname=NAME) as server:
            self.retire()
            new = self.add("Клиент")
            Router.objects.create(owner=self.owner, name="Клиент")
            Connection.objects.update(wg_setup_started=None, status="offline", diagnostic_message=SNI_HTTP_DENIED,
                                      checked_at=timezone.now())
            WireGuardPeer.objects.update(checked_at=timezone.now()-timedelta(minutes=5))
            server.requests.clear()
            self.assertEqual(resume_rejoins(), 1)
            tick()
            self.assertFalse(server.requests)
            WireGuardPeer.objects.update(checked_at=timezone.now(), handshake=timezone.now())
            tick()
            new.refresh_from_db()
            self.assertEqual((new.status, new.endpoint), ("online", self.endpoint))

    def test_resume_exact_name_skips_failed_password(self):
        with tls_router(require_sni=True, hostname=NAME):
            self.retire()
            new = self.add()
            Connection.objects.update(wg_setup_started=None, status="offline", diagnostic_message="HTTP 401",
                                      checked_at=timezone.now())
            self.assertEqual(resume_rejoins(), 0)
            Connection.objects.update(diagnostic_message=SNI_HTTP_DENIED)
            self.assertEqual(resume_rejoins(), 1)
            tick()
            new.refresh_from_db()
            self.assertEqual(new.status, "online")

    def test_ambiguous_names_stay_in_manual_settings_only(self):
        with tls_router(require_sni=True, hostname=NAME) as server:
            self.retire()
            record = RouterCertificate.objects.get()
            tag = "f"*64
            RouterCertificate.objects.create(owner=self.owner, lookup=tag,
                sealed=seal(tag, *unpack(record.sealed, record.lookup)), expires_at=record.expires_at)
            new = self.add("Офис")
            new.wg_auto_http = False
            new.save()
            server.names.clear()
            tick()
            self.assertNotIn(NAME, server.names)
            self.assertEqual(resume_rejoins(), 0)
            self.assertNotContains(self.client.get(self.path, secure=True), "Сверить и подключить")
            access = self.path + "wg/access/"
            page = self.client.get(access, secure=True)
            self.assertContains(page, "Сверить и подключить")
            self.assertNotContains(page, NAME)
            choice = page.context["remembered"][0]["value"]
            post = {"access": "remembered", "choice": choice}
            server.requests.clear()
            self.client.post(access, dict(post, choice="f"*64), secure=True)
            Connection.objects.update(checked_at=timezone.now() - timedelta(minutes=10))
            self.client.post(access, post, secure=True)
            self.assertFalse(server.requests)
            post["choice"] = self.client.get(access, secure=True).context["remembered"][0]["value"]
            self.client.post(access, post, secure=True)
            new.refresh_from_db()
            self.assertEqual((new.status, new.endpoint), ("online", self.endpoint))
            self.assertEqual(RouterCertificate.objects.count(), 1)

    def test_new_trusted_key_with_identical_name_cannot_receive_credentials(self):
        with tls_router(require_sni=True, hostname=NAME):
            self.retire()
        with tls_router(require_sni=True, hostname=NAME) as server:
            new = self.add()
            tick()
            self.assertIn(NAME, server.names)
            self.assertFalse(server.requests)
            new.refresh_from_db()
            self.assertEqual((new.status, new.wg_tls_pin), ("offline", "pending"))
            self.assertIn("прежний сертификат", new.diagnostic_message)
            original = new.password
            data = dict(access="password", wg_username="admin", wg_password="not-saved")
            self.client.post(self.path + "wg/access/", data, secure=True)
            new.refresh_from_db()
            self.assertEqual((new.password, new.wg_tls_pin), (original, "pending"))
            self.assertFalse(server.requests)
            self.assertEqual(set(server.destinations), {(self.peer.ip, 443)})
            self.assertTrue(RouterCertificate.objects.exists())

    def test_renamed_device_with_different_key_never_receives_password_or_http(self):
        with tls_router(require_sni=True, hostname=NAME):
            self.retire()
        with tls_router(require_sni=True, hostname=NAME) as server:
            new = self.add("Другой клиент")
            tick()
            self.assertEqual(set(server.destinations), {(new.wg_peer.ip, 443)})
            self.assertIn(NAME, server.names)
            self.assertFalse(server.requests)
            new.refresh_from_db()
            self.assertEqual((new.status, new.wg_tls_pin), ("offline", "pending"))
            self.assertTrue(RouterCertificate.objects.exists())

    def test_other_owner_duplicate_name_expiry_and_tamper(self):
        with tls_router(require_sni=True, hostname=NAME):
            self.retire()
        other = User.objects.create_user(username="other")
        self.client.force_login(other)
        profile = self.add()
        self.assertIsNone(recall(profile))
        profile.router.owner = self.owner
        profile.router.save()
        self.assertTrue(recall(profile))
        duplicate = Router.objects.create(owner=self.owner, name="дача")
        self.assertTrue(recall(profile).renamed)
        duplicate.delete()
        record = RouterCertificate.objects.get()
        RouterCertificate.objects.update(sealed="invalid")
        self.assertIsNone(recall(profile))
        RouterCertificate.objects.update(sealed=record.sealed, expires_at=timezone.now()-timedelta(seconds=1))
        self.assertIsNone(recall(profile))
        expire_leases()
        self.assertFalse(RouterCertificate.objects.exists())

    def test_no_consent_no_memory(self):
        with tls_router(require_sni=True, hostname=NAME):
            self.retire(keep=False)
        self.assertFalse(RouterCertificate.objects.exists())

    def test_unsuccessful_hub_removal_cannot_publish_a_hint(self):
        with tls_router(require_sni=True, hostname=NAME):
            old = self.add()
            old.endpoint, old.wg_tls_pin = self.endpoint, ""
            old.save()
            refresh_connection(old)
            self.hub.side_effect = HubError("offline")
            self.forget()
            self.assertTrue(WireGuardPeer.objects.filter(deleting=True).exists())
            self.assertFalse(RouterCertificate.objects.exists())
