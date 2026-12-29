import secrets
import tempfile
import uuid
from pathlib import Path
from unittest.mock import patch

from aiohttp import ClientSession
from aiohttp.test_utils import TestServer
from asgiref.sync import async_to_sync
from django.test import SimpleTestCase, TransactionTestCase, override_settings

from scripts import app_certificates as certs
from . import wg_proxy
from .models import ProxyGrant, ProxyOrigin, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY
from .wg_origins import reserve


@override_settings(**CONFIG, WG_HTTP_ORIGINS=True)
class AppOrigins(TransactionTestCase):
    def setUp(self):
        owner = User.objects.create_user(username="owner")
        self.client.force_login(owner)
        self.router = Router.objects.create(owner=owner, name="Lab")
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        self.peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True)
        self.app = self.peer.apps.create(name="One", scheme="http", port=2222)
        for _ in range(3):
            ProxyOrigin.objects.create(host_id=uuid.uuid4())

    def open(self, app):
        return self.client.post(f"/routers/{self.router.pk}/wg/apps/{app.pk}/open/",
                                secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"])

    def test_isolation_redemption_and_expiry(self):
        first, second = self.open(self.app), self.open(self.app)
        other = self.open(self.peer.apps.create(name="Two", scheme="http", port=2000))
        self.assertEqual(first.context["host"], second.context["host"])
        self.assertNotEqual(first.context["host"], other.context["host"])
        self.assertNotEqual(first.context["ticket"], second.context["ticket"])
        self.assertEqual(ProxyOrigin.objects.filter(target__isnull=True).count(), 1)
        host = first.context["host"].split(".")[0]
        wrong = other.context["host"].split(".")[0]
        sessions = []
        authorize = async_to_sync(wg_proxy.authorize)
        for page in [first, second]:
            ticket = page.context["ticket"]
            token = secrets.token_urlsafe(32)
            self.assertIsNone(authorize(wrong, ticket, token))
            route = authorize(host, ticket, token)
            self.assertIsNotNone(route)
            self.assertEqual(route.origin, "https://" + first.context["host"])
            self.assertIsNone(authorize(host, ticket, token))
            self.assertIsNone(authorize(wrong, token))
            self.assertEqual(authorize(host, token), route)
            sessions.append((token, route))
        self.assertNotEqual(sessions[0][1].host_id, sessions[1][1].host_id)
        self.assertNotEqual(*(wg_proxy.cookie_prefix(route) for _, route in sessions))
        self.client.logout()
        for token, _ in sessions:
            self.assertIsNone(authorize(host, token))

    def test_target_change_delete_and_exhaustion(self):
        first = reserve(self.app)
        self.app.port = 2223
        self.app.save()
        next_host = reserve(self.app)
        self.assertNotEqual(first, next_host)
        self.app.delete()
        new = self.peer.apps.create(name="One", scheme="http", port=2222)
        self.assertNotIn(reserve(new), [first, next_host])
        other = self.peer.apps.create(name="Two", scheme="http", port=2000)
        self.assertEqual(self.open(other).status_code, 503)
        self.assertFalse(ProxyGrant.objects.exists())
        self.assertEqual(self.open(new).status_code, 200)
        ProxyOrigin.objects.create(host_id=uuid.uuid4())
        self.assertEqual(self.open(other).status_code, 200)

    def test_entry_clear_storage_and_block_service_workers(self):
        page = self.open(self.app)
        async_to_sync(self.check_entry)(page.context["host"], page.context["ticket"])

    async def check_entry(self, host, ticket):
        async with TestServer(wg_proxy.application()) as gateway, ClientSession() as browser:
            headers = {"Host": host, "X-Forwarded-Proto": "https", "Origin": "https://" + CONFIG["WG_PANEL_HOST"]}
            url = gateway.make_url(wg_proxy.ENTRY)
            self.assertEqual((await browser.post(url, headers={**headers, "Service-Worker": "script"},
                                                 data={"ticket": ticket})).status, 403)
            response = await browser.post(url, headers=headers, data={"ticket": ticket})
            self.assertEqual(response.status, 200)
            self.assertTrue(response.cookies[wg_proxy.AUTH]["httponly"])
            self.assertIn('"storage"', response.headers["Clear-Site-Data"])
            self.assertEqual((await browser.post(url, headers=headers, data={"ticket": ticket})).status, 403)


class CertificateReserve(SimpleTestCase):
    def setUp(self):
        pool = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(certs, "POOL", pool))
        self.db = self.enterContext(patch.object(certs, "database", return_value=0))
        self.run = self.enterContext(patch.object(certs, "run"))
        self.verify = self.enterContext(patch.object(certs, "verify"))
        self.domain = "nested.home.example.invalid"

    def test_webroot_without_provider_or_wildcard(self):
        labels = certs.names(1)
        self.assertEqual(labels, certs.names(1))
        self.assertEqual(len(set(labels)), certs.BATCH)
        with patch.object(certs.subprocess, "check_output", return_value=b"does match certificate"), \
                patch.object(certs, "GATEWAY", Path("deploy/wireguard/gateway.nginx")):
            certs.maintain(self.domain, "prepare")
        cmd = self.run.call_args_list[0].args
        self.assertIn("--webroot", cmd)
        self.assertIn("--non-interactive", cmd)
        self.assertNotIn("--manual", cmd)
        self.assertEqual([cmd[i+1] for i, arg in enumerate(cmd) if arg == "-d"],
                         [label + "." + self.domain for label in labels])
        site = (certs.POOL / "1.site").read_text()
        self.assertNotIn("*.apps.example.net", site)
        self.assertIn("keenpanel-apps-1", site)
        self.assertIn(labels[0], site)
        self.db.assert_not_called()
        certs.maintain(self.domain, "publish")
        self.db.assert_called_once_with(labels)
        self.db.return_value = certs.RESERVE
        self.run.reset_mock()
        certs.maintain(self.domain, "refill")
        self.run.assert_not_called()

    def test_failure_does_not_publish_or_reissue_immediately(self):
        (certs.POOL / "published").write_text("1")
        self.verify.side_effect = RuntimeError("no TLS")
        with patch.object(certs, "issue", return_value="site") as issue:
            with self.assertRaises(RuntimeError):
                certs.maintain(self.domain, "refill")
            self.assertFalse((certs.POOL / "2.site").exists())
            self.db.assert_called_once_with()
            certs.maintain(self.domain, "refill")
            issue.assert_called_once()
            (certs.POOL / "retry").unlink()
            self.verify.side_effect = None
            certs.maintain(self.domain, "refill")
            self.assertEqual(issue.call_args_list[0], issue.call_args_list[1])
            self.db.assert_called_with(certs.names(2))
            self.assertEqual((certs.POOL / "published").read_text(), "2")
