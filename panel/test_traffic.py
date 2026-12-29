import io
import json
from datetime import timedelta
from time import time
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone

from . import traffic
from .management.commands.check_status import normalize_interfaces
from .management.commands.collect_traffic import Session, collect
from .models import Connection, PanelEvent, Router, TrafficFrame, TrafficPeriod, TrafficWatch, User, WireGuardLease, WireGuardPeer
from .secrets import encrypt_secret
from .test_wg_https import HOST, Keenetic, tls_router
from .test_wireguard import CONFIG, KEY

HOME = "Bridge::Home"
SOURCE = [{"id": "Bridge0", "name": "Home", "type": "Bridge", "state": "up", "speed": 1000}]
COMMAND = "panel.management.commands.collect_traffic"


@override_settings(**CONFIG)
class TrafficTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = Router.objects.create(owner=self.owner, name="Office")
        self.c = Connection.objects.create(
            router=self.router, name="Office", method="direct", endpoint=f"https://{HOST}:443",
            username="admin", password="fernet$" + encrypt_secret("test-password"), status="online",
            checked_at=timezone.now(), interfaces_data=normalize_interfaces(SOURCE))
        self.path = f"/routers/{self.router.pk}/connections/{self.c.pk}/interfaces/traffic/"

    def test_interface_opens_stored_traffic_by_default(self):
        page = self.client.get(f"/routers/{self.router.pk}/", secure=True)
        self.assertNotContains(page, "data-chart=")
        self.assertContains(page, 'data-period="86400" aria-pressed="true"')
        self.assertContains(page, 'data-period="300" aria-pressed="false"')
        result = self.client.post(self.path, {"interface": HOME, "period": 86400}, secure=True)
        self.assertIn("history", result.json())
        self.assertFalse(TrafficWatch.objects.exists())

    def test_only_live_graph_starts_worker_even_after_restart(self):
        for data in ({}, {"interface": HOME, "period": 3600}):
            self.assertEqual(self.client.post(self.path, data, secure=True).status_code, 200)
        with patch(COMMAND+".background") as job:
            call_command("collect_traffic", once=True)
            job.assert_not_called()
            self.client.post(self.path, {"interface": HOME}, secure=True)
            call_command("collect_traffic", once=True)
            job.assert_called_once()
            TrafficWatch.objects.update(until=int(time()) - 1)
            call_command("collect_traffic", once=True)
            job.assert_called_once()

    def test_manual_check_samples_over_the_same_session_without_firewall_or_watch(self):
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        self.c.wg_peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True,
                                                    handshake=timezone.now(), checked_at=timezone.now())
        self.c.save()
        with (tls_router(require_sni=True) as server, patch("panel.wg_views.enqueue_checks"),
              patch("panel.wg_firewall.sync_firewalls") as firewall):
            result = self.client.post(self.path.replace("interfaces/traffic/", "check/"), secure=True)
            self.assertEqual(result.status_code, 302)
            self.assertEqual(sum(p == "/auth" for p, _ in server.requests), 2)
            self.assertEqual(sum(p == "/rci/" for p, _ in server.requests), 1)
            self.assertEqual(self.c.traffic_frames.get().counters, {HOME: [234, 123]})
            self.assertEqual(self.c.network_snapshots.count(), 1)
            self.assertFalse(TrafficWatch.objects.exists())
            firewall.assert_not_called()

    def test_first_handshake_then_three_hours_one_login_including_acl_and_traffic(self):
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        now = timezone.now()
        peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True,
            handshake=now, checked_at=now, firewall_enabled=True)
        Connection.objects.filter(pk=self.c.pk).update(wg_peer=peer, checked_at=None, wg_setup_started=now,
                                                       status="unknown", method="vpn")
        with tls_router(require_sni=True) as server, patch("panel.wg_firewall.reconcile", return_value="OK") as acl:
            call_command("wg_onboard", once=True)
            self.assertEqual(self.c.traffic_frames.get().counters, {HOME:[234,123]})
            self.assertEqual(PanelEvent.objects.filter(level="login").count(), 1)
            self.assertIsNotNone(acl.call_args.kwargs["opener"])
            server.requests.clear()
            for minutes in (10, 15, 179):
                Connection.objects.update(checked_at=now - timedelta(minutes=minutes))
                WireGuardPeer.objects.update(firewall_checked_at=now - timedelta(minutes=185))
                call_command("wg_check")
                call_command("wg_onboard", once=True)
                call_command("collect_traffic", once=True)
            self.assertEqual(server.requests, [])
            Connection.objects.update(checked_at=now - timedelta(minutes=180))
            call_command("wg_check")
            call_command("wg_check")
            self.assertEqual(acl.call_count, 2)
            self.assertEqual([p for p, _ in server.requests].count("/auth"), 2)  # challenge + one POST
            self.assertEqual(PanelEvent.objects.filter(level="login").count(), 2)

    def test_background_rate_is_not_a_live_or_hourly_measurement(self):
        frames = [(1, {HOME:[1, 2]}), (10901, {HOME:[10901, 21802]})]
        self.assertFalse(traffic.recent(frames, 10901))
        self.assertFalse(any(traffic.history(frames, 10901, 3600, HOME)["rows"]))
        rows = traffic.history(frames, 10901, 86400, HOME)["rows"]
        self.assertEqual(sum(r[0] for r in rows if r), 10900)

    def test_owner_only_and_period_validation(self):
        self.assertEqual(self.client.get(self.path, secure=True).status_code, 405)
        for data in ({"period": 500}, {"period": "bogus"}, {"period": 3600}, {"interface": "../bad"}):
            self.assertEqual(self.client.post(self.path, data, secure=True).status_code, 400)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.post(self.path, secure=True).status_code, 404)
        self.assertFalse(TrafficWatch.objects.exists())

    def test_sample_scoped_by_connection_with_shared_lease_and_cascade(self):
        ts = int(time())
        other = Connection.objects.create(router=self.router, endpoint=self.c.endpoint)
        traffic.record(other, {"foreign": [45, 50]}, ts)
        traffic.record(self.c, {HOME: [100, 200]}, ts - 5)
        traffic.record(self.c, {HOME: [200, 200]}, ts)
        for period in traffic.PERIODS:
            page = self.client.post(self.path, {"period": period, "interface": HOME}, secure=True)
            self.assertEqual(page.status_code, 200)
            self.assertIn("no-store", page.headers["Cache-Control"])
            self.assertEqual(page.json()["live"], {HOME: [[ts, 100, 0, 5]]})
            self.assertNotContains(page, self.c.password)
            if period != 300:
                self.assertEqual(page.json()["history"]["peaks"], [160, 0])
        self.assertEqual(TrafficWatch.objects.count(), 1)
        self.c.delete()
        self.assertFalse(TrafficWatch.objects.exists())
        self.assertEqual(TrafficFrame.objects.get().connection, other)

    def test_endpoint_inactivity_never_causes_live_requests(self):
        self.c.status = "offline"
        self.c.save()
        self.assertFalse(self.client.post(self.path, secure=True).json()["online"])
        self.assertFalse(TrafficWatch.objects.exists())

    def test_missing_reset_and_long_gap_are_not_zero_or_spikes(self):
        frames = [(1, {HOME:[23, 45]}), (6, {HOME:[2, 55]}), (11, {}),
                  (16, {HOME:[52, 200]}), (600, {HOME:[300, 300]})]
        self.assertEqual(traffic.recent(frames, 600), {})
        self.assertFalse(any(traffic.history(frames, 600, 3600, HOME)["rows"]))
        for bad in (None, {}, {"rxbytes": 1}, {"txbytes": -1, "rxbytes": 9},
                    {"txbytes": False, "rxbytes": 8}, {"rxbytes": 2**64, "txbytes": 0}):
            self.assertIsNone(traffic.counters(bad))

    def test_intervals_split_across_bins_without_rounding_loss(self):
        frames = [(299, {HOME:[20, 10]}), (303, {HOME:[121, 61]})]
        result = traffic.history(frames, 3600, 3600, HOME)
        self.assertEqual(result["rows"][:2], [[25, 12, 1], [76, 39, 3]])
        self.assertEqual(result["peaks"], [202, 102])
        self.assertIsNone(result["rows"][2])

    def period_data(self, key=HOME):
        data = {"interface": key, "period": 86400} if key else {}
        return self.client.post(self.path, data, secure=True).json()

    def test_existing_frames_and_first_scheduled_sample_need_no_live_watch(self):
        ts = int(time()) - 10800
        TrafficFrame.objects.create(connection=self.c, stamp=ts, expires=ts+86400, counters={HOME:[40, 50]})
        self.assertEqual(self.period_data("")["totals"][HOME]["total"], 90)
        traffic.record(self.c, {HOME:[45, 50]}, ts+10800)
        data = self.period_data()
        self.assertEqual(data["totals"][HOME]["total"], 95)
        self.assertEqual(sum(r[0] for r in data["history"]["rows"] if r), 5)
        self.assertFalse(TrafficWatch.objects.exists())

    def test_reconnect_with_growing_counters_and_longer_uptime_is_per_interface(self):
        ts = int(time()) - 21600
        other = "Bridge::Office"
        self.c.interfaces_data = normalize_interfaces(SOURCE + [dict(SOURCE[0], name="Office", id="Bridge1")])
        self.c.save()
        for i, uptime in enumerate([100, 400, 11200]):
            stamp = ts + i * 10800
            self.c.interfaces_at = self.c.diagnostics_at = timezone.datetime.fromtimestamp(stamp, tz=timezone.get_current_timezone())
            self.c.uptime_seconds = 5000+i*10800
            self.c.interfaces_data[0]["uptime_seconds"] = uptime
            traffic.record(self.c, {HOME:[100+i*100, 50+i*50], other:[900+i*20, 0]}, stamp)
        data = self.period_data()
        self.assertEqual(data["totals"][HOME], dict(rx=100, tx=50, total=150, observed=True,
                                                     started=ts+10800, updated=ts+21600, reason="link"))
        self.assertEqual(data["previous"][0]["total"], 150)
        self.assertEqual(data["totals"][other]["total"], 940)
        self.assertEqual(sum(row[0] for row in data["history"]["rows"] if row), 100)
        self.assertEqual(self.period_data(other)["previous"], [])
        self.assertFalse(TrafficWatch.objects.exists())

    def test_reboot_jitter_and_reused_diagnostics_do_not_repeat_reset(self):
        now = timezone.now()
        stamp = int(now.timestamp())
        for delay, uptime, counts in [(21600, 8000, [100, 100]), (10800, 18795, [200, 200]),
                                      (5, 800, [300, 300])]:
            self.c.diagnostics_at = now - timedelta(seconds=delay)
            self.c.uptime_seconds = uptime
            traffic.record(self.c, {HOME:counts}, stamp-delay)
        traffic.record(self.c, {HOME:[304, 310]}, stamp)
        data = self.period_data()
        self.assertEqual(data["totals"][HOME]["reason"], "boot")
        self.assertEqual(data["totals"][HOME]["total"], 14)
        self.assertEqual([p["total"] for p in data["previous"]], [400])
        self.assertEqual(data["live"][HOME], [[stamp, 4, 10, 5]])

    def test_offline_without_counters_and_reset_with_zero(self):
        ts = int(time())
        item = self.c.interfaces_data[0]
        traffic.record(self.c, {HOME:[2**64-1, 200]}, ts-20)
        traffic.record(self.c, {HOME:[0, 3]}, ts-15)
        item["status_key"] = "offline"
        traffic.record(self.c, {}, ts-10)
        self.assertEqual(self.period_data()["totals"][HOME]["updated"], ts-15)
        item["status_key"] = "online"
        traffic.record(self.c, {HOME:[100, 80]}, ts-5)
        traffic.record(self.c, {HOME:[125, 90]}, ts)
        traffic.record(self.c, {HOME:[0, 0]}, ts)
        data = self.period_data()
        self.assertEqual(data["totals"][HOME]["total"], 35)
        self.assertEqual([p["total"] for p in data["previous"]], [3, 2**64+199])
        self.assertEqual(data["live"][HOME], [[ts, 25, 10, 5]])

    def test_periods_survive_frame_compaction_and_expire_with_connection(self):
        ts = int(time())
        traffic.record(self.c, {HOME:[90, 90]}, ts-31*86400)
        traffic.record(self.c, {HOME:[5, 10]}, ts-5)
        traffic.record(self.c, {HOME:[1, 2]}, ts)
        self.c.traffic_frames.all().delete()
        call_command("collect_traffic", once=True)
        self.assertEqual(self.c.traffic_periods.count(), 2)
        data = self.period_data()
        self.assertEqual(data["totals"][HOME]["total"], 3)
        self.assertEqual([p["total"] for p in data["previous"]], [15])
        self.c.delete()
        self.assertFalse(TrafficPeriod.objects.exists())

    def test_three_retention_tiers(self):
        for ts in [3600, 3605, 3900, 7200]:
            traffic.record(self.c, {HOME: [1, 2]}, ts)
        self.assertEqual([f.expires-f.stamp for f in self.c.traffic_frames.order_by("stamp")],
                         [30*86400+11400, 360, 86400+300, 30*86400+11400])

    def test_batch_is_bounded_and_never_uses_user_supplied_commands(self):
        self.c.interfaces_data += [{"name": "bad;name"}, {"name": "Home 2", "rci_id":"Port0"}]
        opener = Mock()
        opener.open.return_value = io.BytesIO(b'[{"stat":{"rxbytes":"3","txbytes":0}},{}]')
        self.assertEqual(traffic.sample(self.c, opener), {HOME: [3,0]})
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, self.c.endpoint+"/rci/")
        self.assertEqual(json.loads(req.data), [
            {"show": {"interface": {"name": key, "stat": {}}}} for key in ["Bridge0","Port0"]])
        opener.open.return_value = io.BytesIO(b'[{"rxbytes":1,"txbytes":2}]')
        self.assertEqual(traffic.sample(self.c, opener), {})
        opener.open.return_value = io.BytesIO(b"x" * (traffic.LIMIT + 1))
        with self.assertRaises(ValueError):
            traffic.sample(self.c, opener)

    def test_wireguard_tls_reuses_authenticated_session_and_leaves_diagnostics_alone(self):
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        self.c.wg_peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True,
                                                        handshake=timezone.now(), checked_at=timezone.now())
        self.c.save()
        login = Keenetic.do_POST
        requests = []

        def post(handler):
            if handler.path == "/auth":
                return login(handler)
            requests.append((handler.path, handler.headers.get("Cookie")))
            handler.rfile.read(int(handler.headers["Content-Length"]))
            handler.send_response(200)
            handler.end_headers()
            handler.wfile.write(b'[{"show":{"interface":{"stat":{"rxbytes":234,"txbytes":123}}}}]')

        with tls_router(require_sni=True) as server, patch.object(Keenetic, "do_POST", post):
            session = Session()
            collect(self.c.pk, session)
            collect(self.c.pk, session)
            self.assertEqual(requests, [("/rci/", "sid=ok")]*2)
            self.assertEqual(set(server.destinations), {("10.77.0.2",443)})
            self.assertEqual(len([s for s in server.requests if s[0] == "/auth"]), 2)
            WireGuardPeer.objects.update(deleting=True)
            collect(self.c.pk, session)
            self.assertEqual(len(requests), 2)
        self.assertEqual(self.c.traffic_frames.first().counters, {HOME:[234,123]})
        current = Connection.objects.get()
        self.assertEqual((current.checked_at, current.wg_https_misses, current.interfaces_data),
                         (self.c.checked_at, 0, self.c.interfaces_data))

    def test_rejected_login_backs_off_until_profile_changes(self):
        with patch(COMMAND+".connection_opener", side_effect=HTTPError("",401,"",{},None)) as opener:
            session = Session()
            collect(self.c.pk, session)
            collect(self.c.pk, session)
            self.assertEqual(opener.call_count, 1)
            Connection.objects.update(username="changed")
            collect(self.c.pk, session)
            self.assertEqual(opener.call_count, 2)

    def test_stale_profile_discarded(self):
        def changed(*args):
            Connection.objects.update(endpoint="https://other.example.com")
            return {HOME:[1, 2]}
        with patch(COMMAND+".connection_opener"), patch(COMMAND+".sample", side_effect=changed):
            collect(self.c.pk, Session())
        self.assertFalse(TrafficFrame.objects.exists())
