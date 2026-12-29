"""Loopback HTTPS plus an in-memory hub. No real network or device configuration."""
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone

from .models import (Connection, ManagedPermit, RemovalNotice, RemovalResult as Result, Router,
                     User, WireGuardLease, WireGuardPeer)
from .test_acl_survey import GROUP, RULE, VPN, WG
from .test_wg_https import HOST, Keenetic, tls_router
from .test_wireguard import CONFIG, KEY, SERVER
from .wg_firewall import sync_firewalls
from .wireguard import expire_leases, HubError


@override_settings(**CONFIG)
class ProfileRemovalTests(TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(KEEN_WG_LOCK=Path(tmp) / "hub.lock"))
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = Router.objects.create(owner=self.owner, name="Office")
        self.path = f"/routers/{self.router.pk}/"
        WireGuardLease.objects.create(router=self.router, ip=VPN)
        self.peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True)
        self.rci = Connection.objects.create(router=self.router, wg_peer=self.peer, method="vpn",
            endpoint=f"https://{HOST}:443", auth_method="token", password="lab-only")
        self.other = {"ip": {"address": {"address": "10.2.0.2", "mask": "255.255.255.255"}}}
        self.live = dict(WG, wireguard={"public-key": KEY, "peer": [{"public-key": SERVER}]})
        self.device = WG["id"]
        self.profile = {
            "ip": {"address": {"address": VPN, "mask": "255.255.255.0"}, "access-group": []},
            "wireguard": {"peer": [{"key": SERVER,
                "allow-ips": [{"address": "10.77.0.1", "mask": "255.255.255.255"}]}]},
        }
        self.tree = {self.device: self.profile, "Wireguard0": self.other, "Bridge0": {}}
        self.startup = deepcopy(self.tree)
        self.calls, self.hub_calls, self.rows = [], [], []
        self.failure = ""
        self.unsaved = self.fail_hub = False
        self.enqueue = self.enterContext(patch("panel.wg_health.enqueue"))

        def hub(peers):
            self.hub_calls.append([p.public for p in peers])
            if (not peers and self.fail_hub) or self.failure == "hub":
                raise HubError("Unavailable")
            return {"public": SERVER, "stats": {p.public: [0, 0, 0] for p in peers}}

        self.enterContext(patch("panel.wireguard.reconcile", side_effect=hub))
        self.server = self.enterContext(tls_router())

        def reply(handler, data):
            handler.send_response(200)
            handler.end_headers()
            handler.wfile.write(json.dumps(data).encode())

        def get(handler):
            if handler.headers.get("X-NDMA-TKN") != "lab-only" or self.failure == "offline":
                return handler.send_error(403)
            answer = {
                "show/interface": [WG, {"id": "Wireguard0", "address": "10.2.0.2"}],
                "show/interface/" + self.device: self.live,
                "show/rc/access-list": self.rows or {},
                "show/rc/interface": self.tree,
                "show/rc": {"interface": self.tree, "system": {"host": "lab-only"}, "ip": ({"route": [{"via": self.device}]} if self.failure == "route" else {"test": 1})},
                "show/sc": {"interface": self.startup, "system": {"host": "lab-only"},
                            "ip": {"test": 2 if self.unsaved else 1}},
            }
            reply(handler, answer[handler.path.removeprefix("/rci/")])

        def post(handler):
            if handler.headers.get("X-NDMA-TKN") != "lab-only" or handler.path != "/rci/":
                return handler.send_error(403)
            data = json.loads(handler.rfile.read(int(handler.headers["Content-Length"])))
            self.calls.append(data)
            if isinstance(data, dict):
                if data["parse"].startswith("no interface "):
                    self.profile["ip"]["access-group"].clear()
                elif data["parse"].startswith("no access-list "):
                    self.rows.clear()
                return reply(handler, {})
            if self.failure == "deny":
                return handler.send_error(403)
            if self.failure != "ignored":
                self.tree.pop(self.device)
            if self.failure == "lost":
                handler.close_connection = True
                return
            if self.failure == "malformed":
                return reply(handler, [{}, {}, {"show": {"rc": {"interface": {}}}}, {}])
            if self.failure == "truncated":
                self.tree["Wireguard0"] = {}
            results = [{}]
            if {"system": {"configuration": {"save": {}}}} in data:
                self.startup = deepcopy(self.tree)
                results.append({})
            reply(handler, results + [{"show": {"rc": {"interface": self.tree}}},
                                      {"show": {"sc": {"interface": self.startup}}}])

        self.enterContext(patch.object(Keenetic, "do_GET", get))
        self.enterContext(patch.object(Keenetic, "do_POST", post))

    def submit(self):
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(self.path + "delete/", {
                "confirm": "delete-client", "remove_profile": "yes", "device": "Wireguard0",
            }, secure=True)
        self.assertRedirects(response, "/clients/", fetch_redirect_response=False)

    def complete(self, outcome):
        sync_firewalls()
        self.assertFalse(Router.objects.filter(pk=self.router.pk).exists())
        self.assertFalse(WireGuardPeer.objects.filter(pk=self.peer.pk).exists())
        self.assertFalse(Connection.objects.filter(pk=self.rci.pk).exists())
        self.assertEqual(self.hub_calls[-1], [])
        self.assertEqual(RemovalNotice.objects.get().result, outcome)
        page = self.client.get("/clients/", secure=True)
        self.assertNotContains(page, outcome.label)
        items = self.client.get("/notifications/", secure=True).json()["items"]
        self.assertIn(outcome.label, items[0]["text"])
        self.assertFalse(any(row["url"] for row in items))
        for secret in ("lab-only", KEY, SERVER):
            self.assertNotContains(page, secret)

    def permit(self):
        label = "KPW123456789ABC"
        self.rows.append(dict(RULE, acl=label, description=""))
        self.profile["ip"]["access-group"].append(dict(GROUP, acl=label))
        ManagedPermit.objects.create(peer=self.peer, label=label, device=self.device, attached=True,
            source=RULE["source"], destination=RULE["destination"], port=2222)
        return label

    def test_legacy_connection_gets_proof_from_the_authenticated_cleanup_session(self):
        from .models import RouterCertificate
        from .test_wg_upgrade import NAME

        self.rci.endpoint = f"https://{NAME}:443"
        self.rci.save()
        self.assertFalse(self.rci.wg_tls_identity)
        with tls_router(require_sni=True, hostname=NAME):
            self.client.post(self.path + "delete/", {
                "confirm": "delete-client", "remove_profile": "yes", "keep_certificate": "yes",
            }, secure=True)
            self.complete(Result.CONFIRMED)
        self.assertTrue(RouterCertificate.objects.filter(owner=self.owner).exists())

    def test_pending_removal_not_counted_even_if_router_was_online(self):
        Connection.objects.filter(pk=self.rci.pk).update(status="online")
        for i in range(4):
            other = Router.objects.create(owner=self.router.owner, name=f"Router {i}")
            other.connections.create(name="Direct", method="direct", endpoint="https://router.example.com",
                                     status="online")
        self.assertEqual(self.client.get("/", secure=True).context["active_count"], 5)
        self.submit()
        overview = self.client.get("/", secure=True)
        clients = self.client.get("/clients/", secure=True)
        self.assertEqual(overview.context["active_count"], 4)
        self.assertEqual(len(clients.context["clients"]), 4)
        self.assertEqual([chart["total"] for chart in overview.context["charts"]], [4] * 4)
        self.assertEqual(clients.context["inventory_revision"], overview.context["inventory_revision"])
        self.assertNotContains(clients, 'data-deleting=')
        self.assertEqual(self.client.get("/notifications/", secure=True).json()["items"][0]["url"], self.path)
        self.assertIn("no-store", clients["Cache-Control"])
        self.complete(Result.CONFIRMED)
        self.assertNotContains(self.client.get("/clients/", secure=True), "data-deleting=")
        self.assertEqual(self.client.get("/clients/", secure=True, HTTP_ACCEPT="application/json").json(),
                         {"deleting": [], "paused": [], "revision": clients.context["inventory_revision"]})

    def test_one_confirmation_removes_rules_first_then_profile_then_key(self):
        label = self.permit()
        self.assertContains(self.client.get(self.path, secure=True), 'name="remove_profile"')
        self.submit()
        self.enqueue.assert_called_once_with(sync_firewalls, self.peer.pk)
        status = self.client.get("/clients/", secure=True, HTTP_ACCEPT="application/json")
        self.assertEqual(status.json()["deleting"], [self.router.pk])
        self.assertEqual(status.json()["paused"], [])
        WireGuardPeer.objects.filter(pk=self.peer.pk).update(firewall_checked_at=timezone.now())
        self.assertNotContains(self.client.get("/clients/", secure=True), "data-paused")
        self.assertEqual(self.client.get("/clients/", secure=True, HTTP_ACCEPT="application/json").json()["paused"],
                         [self.router.pk])
        self.complete(Result.CONFIRMED)
        self.assertEqual(self.calls, [
            {"parse": f"no interface {self.device} ip access-group {label} in"},
            {"parse": f"no access-list {label}"},
            [{"interface": {self.device: {"no": True}}}, {"system": {"configuration": {"save": {}}}},
             {"show": {"rc": {"interface": {}}}}, {"show": {"sc": {"interface": {}}}}],
        ])
        self.assertEqual(self.tree, {"Wireguard0": self.other, "Bridge0": {}})
        self.assertEqual(self.startup, self.tree)
        self.assertEqual(set(self.server.destinations), {(VPN, 443)})
        self.assertEqual(self.hub_calls, [[KEY], []])

    def test_refuse_modified_profile_before_any_write(self):
        self.submit()
        original = deepcopy((self.live, self.tree))
        for mismatch in ("client", "server", "rc", "address", "default", "extra", "acl", "other", "global", "v6", "malformed"):
            with self.subTest(mismatch=mismatch):
                self.live, self.tree = deepcopy(original)
                profile = self.tree[self.device]
                if mismatch == "client":
                    self.live["wireguard"]["public-key"] = SERVER
                elif mismatch == "server":
                    self.live["wireguard"]["peer"][0]["public-key"] = KEY
                elif mismatch == "rc":
                    profile["wireguard"]["peer"][0]["key"] = KEY
                elif mismatch == "address":
                    profile["ip"]["address"]["address"] = "10.77.0.3"
                elif mismatch == "default":
                    profile["wireguard"]["peer"][0]["allow-ips"][0]["mask"] = "0.0.0.0"
                elif mismatch == "extra":
                    profile["wireguard"]["peer"].append({"key": KEY})
                elif mismatch == "acl":
                    profile["ip"]["access-group"].append(GROUP)
                    self.rows = [RULE]
                elif mismatch == "global":
                    profile["ip"]["global"] = {}
                elif mismatch == "v6":
                    profile["wireguard"]["peer"][0]["allow-ips6"] = [{"address": "::"}]
                elif mismatch == "other":
                    self.tree["Wireguard0"]["via"] = self.device
                else:
                    self.live.pop("wireguard")
                self.fail_hub = True
                WireGuardPeer.objects.filter(pk=self.peer.pk).update(profile_cleanup=Result.REQUESTED)
                sync_firewalls()
                self.peer.refresh_from_db()
                self.assertEqual(self.peer.profile_cleanup, Result.PROTECTED)
                self.assertEqual(self.calls, [])
        self.fail_hub = False
        self.complete(Result.PROTECTED)

    def test_rule_conflict_is_reported_without_repeated_logins(self):
        now = timezone.now()
        WireGuardPeer.objects.update(deleting=True, firewall_message="Правило или привязка изменены. Проверьте список.",
                                     firewall_checked_at=now)
        with patch("panel.wg_firewall.reconcile", side_effect=ValueError) as reconcile:
            for age in (2, 10, 179):
                sync_firewalls(due_before=now - timedelta(minutes=180-age))
            reconcile.assert_not_called()
            items = self.client.get("/notifications/", secure=True).json()["items"]
            self.assertEqual(len(items), 1)
            self.assertIn("180 минут", items[0]["text"])
            sync_firewalls(due_before=now)
            reconcile.assert_called_once()

    def test_offline_with_rules_preserves_intent_and_retries(self):
        self.permit()
        self.failure = "offline"
        self.submit()
        sync_firewalls()
        self.peer.refresh_from_db()
        self.assertEqual(self.peer.profile_cleanup, Result.REQUESTED)
        self.assertEqual(self.calls, [])
        self.assertTrue(self.peer.permits.exists())
        self.failure = ""
        self.complete(Result.CONFIRMED)

    def test_compact_app_shortcuts_show_icons_and_names_and_keep_targets(self):
        for name, port, mode in (("AWG Manager", 2222, "manual"), ("Keenetic", 443, "router")):
            self.peer.apps.create(name=name, port=port, scheme="https", login_mode=mode)
        page = self.client.get("/clients/", secure=True).content.decode()
        links = page.split('class="quick-links">', 1)[1].split('class="row-actions"', 1)[0]
        self.assertIn('>AWG Manager</span>', links)
        self.assertIn('>Keenetic</span>', links)
        self.assertEqual(links.count('target="_blank"'), 2)
        self.assertIn('symbol-awg', links)
        self.assertIn('symbol-keenetic', links)
        self.assertNotIn('#i-open', links)
        self.assertNotIn(' · 2222', links)
        self.assertNotIn(' · 443', links)

    def test_scheduled_offline_removal_releases_only_confirmed_peer(self):
        self.permit()
        self.failure = "offline"
        self.submit()
        other = Router.objects.create(owner=self.owner, name=self.router.name)
        WireGuardLease.objects.create(router=other, ip="10.77.0.4")
        survivor = WireGuardPeer.objects.create(router=other, public=SERVER, registered=True)
        sync_firewalls(queue_only=True)
        self.assertTrue(self.peer.permits.exists())
        settings_page = self.client.get("/settings/", secure=True)
        self.assertNotContains(settings_page, "Проверить отзыв доступа")
        self.assertNotContains(settings_page, self.router.name)
        self.assertContains(settings_page, "За клиентами")
        self.assertEqual(self.client.get("/notifications/", secure=True).json()["items"][0]["url"], self.path)
        with patch("panel.wg_firewall.reconcile") as rci:
            sync_firewalls(queue_only=True)
            rci.assert_not_called()
        self.assertEqual(self.hub_calls[-1], [survivor.public])
        self.assertFalse(Router.objects.filter(pk=self.router.pk).exists())
        self.assertTrue(WireGuardPeer.objects.filter(pk=survivor.pk, router=other).exists())
        self.assertFalse(Connection.objects.filter(pk=self.rci.pk).exists())
        self.assertFalse(ManagedPermit.objects.exists())
        self.assertTrue(WireGuardLease.objects.filter(ip=VPN, router=None, released_at__isnull=False).exists())
        self.assertFalse(self.calls)
        item, = self.client.get("/notifications/", secure=True).json()["items"]
        self.assertEqual(item["level"], "warning")
        self.assertIn("Ключ на сервере отозван", item["text"])
        self.assertIn("TCP 2222", item["text"])
        self.assertEqual(item["url"], "")
        self.assertEqual(RemovalNotice.objects.get().result, Result.UNAVAILABLE)

    def test_offline_removal_retains_ownership_on_hub_error(self):
        self.permit()
        self.failure = "offline"
        self.submit()
        sync_firewalls()
        self.fail_hub = True
        sync_firewalls(queue_only=True)
        self.assertTrue(self.peer.permits.exists())
        self.assertTrue(WireGuardLease.objects.filter(router=self.router).exists())
        self.assertFalse(RemovalNotice.objects.exists())
        self.assertEqual(self.hub_calls[-2:], [[], [KEY]])
        self.fail_hub = False
        sync_firewalls(queue_only=True)
        self.assertFalse(WireGuardPeer.objects.exists())

    def test_new_handshake_or_unverified_hub_blocks_offline_path(self):
        self.permit()
        self.failure = "offline"
        self.submit()
        sync_firewalls()
        for stamp in (int(timezone.now().timestamp()), None, -1):
            with patch("panel.wireguard.reconcile", return_value={"stats": {KEY: [stamp, 0, 0]}}):
                sync_firewalls(queue_only=True)
            self.assertTrue(self.peer.permits.exists())
            self.assertFalse(RemovalNotice.objects.exists())
        self.assertFalse(self.calls)
        self.failure = ""
        self.complete(Result.CONFIRMED)

    def test_offline_fallback_requires_confirmed_intent_and_same_key(self):
        from .wireguard import synchronize
        self.permit()
        with self.assertRaises(HubError):
            synchronize(self.router, "delete-client", offline_key=KEY)
        self.submit()
        with self.assertRaises(HubError):
            synchronize(self.router, "delete-client", offline_key=KEY)
        self.failure = "offline"
        sync_firewalls()
        with self.assertRaises(HubError):
            synchronize(self.router, "delete-client", offline_key=SERVER)
        self.assertTrue(self.peer.permits.exists())
        self.assertFalse(self.hub_calls)

    def test_clearing_does_not_repeat_or_interrupt_pending_removal(self):
        self.permit()
        self.failure = "offline"
        self.submit()
        sync_firewalls()
        page = self.client.get("/clients/", secure=True)
        for text in ("data-removal-history", "Удаление клиентов", "Удаление приостановлено"):
            self.assertNotContains(page, text)
        events = self.client.get("/notifications/", secure=True).json()
        self.assertEqual(events["unread"], 1)
        item = events["items"][0]
        self.assertIn("приостановлено", item["text"])
        self.assertEqual(item["url"], self.path)
        self.client.post("/notifications/", {"action":"clear_all", "last":item["id"]}, secure=True)
        sync_firewalls()
        self.assertFalse(self.client.get("/notifications/", secure=True).json()["items"])
        self.assertTrue(self.peer.permits.exists())
        self.assertIn(self.device, self.startup)
        self.failure = ""
        self.complete(Result.CONFIRMED)
        self.assertEqual(self.client.get("/notifications/", secure=True).json()["unread"], 1)

    def test_lost_reply_and_hub_retry_never_repeat_profile_deletion(self):
        self.failure = "lost"
        self.fail_hub = True
        self.submit()
        sync_firewalls()
        self.peer.refresh_from_db()
        self.assertEqual(self.peer.profile_cleanup, Result.UNCERTAIN)
        self.assertFalse(RemovalNotice.objects.exists())
        self.fail_hub = False
        self.complete(Result.UNCERTAIN)
        self.assertEqual(len(self.calls), 1)

    def test_unrelated_changes_are_not_saved(self):
        self.unsaved = True
        self.submit()
        self.complete(Result.VOLATILE)
        self.assertNotIn({"system": {"configuration": {"save": {}}}}, self.calls[0])
        self.assertIn(self.device, self.startup)

    def test_without_management_revoke_server_only_and_show_owner_receipt(self):
        self.rci.delete()
        self.submit()
        self.complete(Result.UNAVAILABLE)
        self.assertFalse(self.calls)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertNotContains(self.client.get("/clients/", secure=True), Result.UNAVAILABLE.label)
        RemovalNotice.objects.update(created_at=timezone.now() - timedelta(minutes=16))
        expire_leases()
        self.assertFalse(RemovalNotice.objects.exists())

    def test_old_card_poll_and_owner_only_dismissal(self):
        poll = self.path + "wg/apps/status/"
        self.submit()
        self.assertTrue(self.client.get(poll, secure=True).json()["deleting"])
        sync_firewalls()
        result = self.client.get(poll, secure=True)
        self.assertEqual(result.status_code, 404)
        self.assertTrue(result.json()["missing"])
        notice = RemovalNotice.objects.get()
        url = f"/clients/notices/{notice.pk}/dismiss/"
        self.assertNotContains(self.client.get("/clients/", secure=True), url)
        self.assertEqual(self.client.get(url, secure=True).status_code, 405)
        self.client.force_login(User.objects.create_user(username="other"))
        self.client.post(url, secure=True)
        self.assertTrue(RemovalNotice.objects.exists())
        self.client.force_login(self.owner)
        self.client.post(url, secure=True)
        self.assertFalse(RemovalNotice.objects.exists())
        self.assertTrue(WireGuardLease.objects.exists())

    def test_false_success_readback_rejected(self):
        self.failure = "ignored"
        self.submit()
        self.complete(Result.REJECTED)

    def test_empty_readback_is_not_success(self):
        self.failure = "malformed"
        self.submit()
        self.complete(Result.UNCERTAIN)

    def test_forbidden_still_revokes_hub(self):
        self.failure = "deny"
        self.submit()
        self.complete(Result.REJECTED)

    def test_route_outside_interface_protects_profile(self):
        self.failure = "route"
        self.submit()
        self.complete(Result.PROTECTED)
        self.assertFalse(self.calls)

    def test_incomplete_interface_readback_is_not_success(self):
        self.failure = "truncated"
        self.submit()
        self.complete(Result.UNCERTAIN)

    def test_hub_outage_before_any_write_retries_preflight(self):
        self.failure = "hub"
        self.submit()
        sync_firewalls()
        self.peer.refresh_from_db()
        self.assertEqual(self.peer.profile_cleanup, Result.REQUESTED)
        self.assertFalse(self.calls)
        self.failure = ""
        self.complete(Result.CONFIRMED)
        self.assertEqual(len(self.calls), 1)

    def test_legacy_form_never_removes_router_profile(self):
        self.client.post(self.path+"delete/", {"confirm": "delete-client"}, secure=True)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.hub_calls, [[]])
        self.assertFalse(RemovalNotice.objects.exists())
