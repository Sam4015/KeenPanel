import io
import json
from time import time
from unittest.mock import Mock, patch

from django.test import TestCase, override_settings
from django.utils import timezone

from . import network_summary as net, traffic, tunnel_history
from .management.commands.check_status import normalize_interfaces
from .models import Connection, NetworkSnapshot, Router, TrafficWatch, TunnelObservation, User, WireGuardPeer
from .test_wireguard import CONFIG, KEY

MAC = "02:00:00:00:00:ab"
WAN = "PPPoE::Provider"
UPLINK = {"name": "Provider", "id": "PPPoE0", "type": "PPPoE", "connected": True,
          "global": True, "security-level": "public"}
HOST = {"mac": MAC, "name": "<b>Tablet</b>", "ip": "192.168.1.12", "active": True}


@override_settings(**CONFIG)
class NetworkTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="owner")
        self.client.force_login(self.owner)
        self.router = Router.objects.create(owner=self.owner, name="Office")
        self.path = f"/routers/{self.router.pk}/"
        self.now = int(time())
        at = timezone.now()
        self.c = Connection.objects.create(
            router=self.router, name="Office", method="direct", endpoint="https://router.example.com:443",
            username="admin", status="online", interfaces_data=normalize_interfaces([UPLINK]),
            checked_at=at, interfaces_at=at, diagnostics_at=at, cpu_load=0, memory_used_kb=62, memory_total_kb=100)

    def test_scheduled_batch_reuses_opener_and_live_batch_excludes_hosts(self):
        opener = Mock()
        stat = {"rxbytes": 100, "txbytes": "0"}
        hosts = {"show": {"ip": {"hotspot": {"host": [dict(HOST, **stat, secret="hidden")]}}}}
        associations = {"station": {"mac": MAC.upper(), "rssi": "-65", "band": "5 GHz"}}
        opener.open.side_effect = [io.BytesIO(json.dumps(body).encode()) for body in
                                   ([stat, hosts, associations], [stat])]
        traffic.scheduled_sample(self.c, opener)
        opener.open.assert_called_once()
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, self.c.endpoint + "/rci/")
        self.assertEqual(json.loads(req.data)[1:], [
            {"show": {"ip": {"hotspot": {}}}}, {"show": {"associations": {}}}])
        self.assertEqual(self.c.traffic_frames.get().counters, {WAN: [100, 0]})
        row = self.c.network_snapshots.get()
        self.assertEqual((row.cpu, row.memory), (0, 62))
        self.assertEqual((row.hosts[MAC]["medium"], row.hosts[MAC]["signal"]), ("5", -65))
        self.assertNotIn("secret", str(row.hosts))
        self.assertEqual(traffic.sample(self.c, opener), {WAN: [100, 0]})
        self.assertEqual(len(json.loads(opener.open.call_args.args[0].data)), 1)
        with patch("panel.traffic.exchange") as exchange:
            page = self.client.get(self.path, secure=True)
            self.assertContains(page, "&lt;b&gt;Tablet&lt;/b&gt;")
            self.assertContains(page, "5 ГГц · 1")
            exchange.assert_not_called()
        self.assertFalse(TrafficWatch.objects.exists())

    def test_card_keeps_network_activity_without_load_gauges_or_history(self):
        net.save_snapshot(self.c, self.now, net.normalize([HOST], []))
        page = self.client.get(self.path, secure=True)
        for label in ("Процессор", "Память", "Нагрузка за сутки", "router-load"):
            self.assertNotContains(page, label)
        for label in ("Без перезагрузки", "Сетевые интерфейсы", "Локальная сеть", "Активность за сутки"):
            self.assertContains(page, label)

    def test_client_columns_group_independent_stacks(self):
        net.save_snapshot(self.c, self.now, net.normalize([HOST], []))
        page = self.client.get(self.path, secure=True)
        _, overview, apps = page.content.decode().split('<div class="client-column">')
        for marker in ('class="card hero"', 'class="card net-wan"', 'id="net-activity"'):
            self.assertIn(marker, overview)
        for marker in ('id="apps"', 'id="channels"', 'id="local-network"'):
            self.assertIn(marker, apps)

    def test_hotspot_totals_belong_to_host_and_ap_maps_to_its_radio(self):
        wireless = normalize_interfaces([
            {"id": "WifiMaster0", "channel": "153", "type": "WifiMaster"},
            {"id": "WifiMaster1", "channel": 3, "type": "WifiMaster"}])
        host = dict(HOST, interface={"id": "Bridge0", "name": "Home"}, rxbytes=100,
                    txbytes=20, ap="WifiMaster1/AccessPoint0")
        station = {"mac": MAC, "ap": "WifiMaster0/AccessPoint1", "rxbytes": 870, "txbytes": 920}
        def snapshot():
            return net.read_hosts([{"host": [host]}, {"station": [station]}], wireless)
        first = snapshot()
        self.assertEqual(first[MAC]["counts"], [100, 20])
        self.assertEqual(first[MAC]["medium"], "5")
        station.clear()
        host.update(rxbytes=200, txbytes=45)
        second = snapshot()
        self.assertEqual(second[MAC]["medium"], "2.4")
        net.save_snapshot(self.c, self.now-10800, first)
        net.save_snapshot(self.c, self.now, second)
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, "125 Б")
        self.assertContains(page, "Трафик устройств")
        self.assertContains(page, "2,4 ГГц · 1")
        self.assertNotContains(page, "<b>Tablet</b>")
        self.assertContains(page, 'class="net-rank net-medium"')
        self.assertNotContains(page, 'id="net-devices" open')

    def test_missing_data_does_not_hide_cards_or_invent_traffic(self):
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, "Трафик WAN")
        self.assertContains(page, "Список устройств появится")
        self.assertNotContains(page, "Трафик устройств")
        net.save_snapshot(self.c, self.now - 200, None)
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, "Роутер не передал список устройств")
        net.save_snapshot(self.c, self.now, net.normalize([HOST], []))
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, "Роутер не передал счётчики")
        self.assertContains(page, "Все устройства")
        self.assertNotContains(page, "Трафик устройств")
        self.assertFalse(TrafficWatch.objects.exists())

    def test_bounded_batches_when_host_commands_cross_boundary(self):
        self.c.interfaces_data = normalize_interfaces([dict(UPLINK, name=f"ISP{i}") for i in range(63)])
        opener = Mock()
        opener.open.side_effect = [
            io.BytesIO(json.dumps([{"rxbytes": i, "txbytes": 0} for i in range(63)] + [{"host": HOST}]).encode()),
            io.BytesIO(json.dumps([{"station": [dict(HOST, frequency=2437)]}]).encode())]
        values, reply = traffic._sample(self.c, opener, scheduled=True)
        self.assertEqual(len(values), 63)
        self.assertEqual([len(json.loads(a.args[0].data)) for a in opener.open.call_args_list], [64, 1])
        self.assertEqual(net.read_hosts(reply)[MAC]["medium"], "2.4")

    def test_unsupported_unknown_zero_and_duplicated_hosts(self):
        self.assertIsNone(net.read_hosts([{"error": "unsupported"}, {}]))
        self.assertIsNone(net.read_hosts([{"host": [HOST]*(net.HOST_LIMIT+1)}]))
        self.assertEqual(net.read_hosts([{"host": []}]), {})
        devices = net.normalize([
            {}, None, dict(HOST, active=False), dict(HOST, mws={"port": "1"}, rxbytes=0, txbytes=0),
            dict(HOST, mac="02:00:00:00:01:02", active=None, ip="bad"),
            dict(HOST, mac="02:00:00:00:01:03", active=False)], [])
        net.save_snapshot(self.c, self.now, devices)
        result = net.dashboard(self.c)["lan"]
        self.assertEqual((result["online"], result["unknown"], result["offline"]), (1, 1, 1))
        self.assertEqual(result["media"], [("Кабель", 1)])
        self.assertEqual(result["top"], [])
        self.assertEqual(devices[MAC]["counts"], [0, 0])

    def test_day_chart_and_ranking_are_separate_and_isolated(self):
        other = Connection.objects.create(router=self.router, name="Other")
        net.save_snapshot(other, self.now, net.normalize([dict(HOST, name="Foreign")], []))
        for i in range(9):
            ts = self.now - (8-i)*net.STEP
            hosts = [dict(HOST, name=f"Test{n}", mac=f"02:00:00:00:00:0{n}", rxbytes=i*n, txbytes=i)
                     for n in range(1, 6)]
            net.save_snapshot(self.c, ts, net.normalize(hosts, []))
            traffic.record(self.c, {WAN: [i*100, i*25], "Bridge::Home": [i*200, i*30]}, ts)
        result = net.dashboard(self.c)
        self.assertEqual(result["wan"]["total"], "1 КБ")
        self.assertFalse(result["wan"]["partial"])
        self.assertEqual([(p["amount"], p["online"]) for p in result["points"]], [(125, 5)]*8)
        lan = result["lan"]
        self.assertEqual([d["name"] for d in lan["top"]], ["Test5", "Test4", "Test3"])
        self.assertEqual((lan["rest"], lan["total"], lan["partial"]), ("40 Б", "160 Б", False))
        self.assertNotIn("Foreign", str(result))
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.get(self.path, secure=True).status_code, 404)
        self.c.delete()
        self.assertEqual(NetworkSnapshot.objects.get().connection, other)

    def test_missing_periods_reset_reboot_and_no_ambiguous_wan(self):
        self.c.interfaces_data = normalize_interfaces([UPLINK, dict(UPLINK, name="Second", id="ISP1")])
        self.assertIsNone(net.wan_key(traffic.interface_map(self.c)))
        self.c.interfaces_data[1]["default_route"] = True
        self.assertEqual(net.wan_key(traffic.interface_map(self.c)), "PPPoE::Second")
        for i,n in enumerate([20, 10, None, 60, 120, 122]):
            hosts = None if n is None else net.normalize([dict(HOST, rxbytes=n, txbytes=0)], [])
            NetworkSnapshot.objects.create(connection=self.c, stamp=self.now-(5-i)*net.STEP, hosts=hosts,
                                           boot=100 if i < 4 else 200)
        result = net.dashboard(self.c)
        self.assertIsNone(result["points"][-4]["online"])
        self.assertEqual(result["lan"]["total"], "2 Б")
        self.assertTrue(result["lan"]["partial"])
        net.expire_snapshots(self.now+net.DAY+net.GAP+1)
        self.assertFalse(self.c.network_snapshots.exists())

    def test_tunnel_timer_does_not_count_unknown_periods_as_outages(self):
        peer = WireGuardPeer.objects.create(router=self.router, public=KEY, registered=True,
                                            handshake=timezone.now(), checked_at=timezone.now())
        tunnel_history.observe()
        tunnel_history.observe()
        self.assertEqual(peer.observations.count(), 1)
        for offset, state in [(10000, "unknown"), (8000, "offline"), (7955, "offline"),
                              (7800, "online"), (240, "offline")]:
            TunnelObservation.objects.create(peer=peer, stamp=self.now-offset, state=state)
        report = tunnel_history.summary(peer)
        self.assertEqual(len(report["slots"]), 48)
        self.assertEqual(report["count"], 2)
        self.assertIn("unknown", report["slots"])
        self.assertEqual(report["slots"].count("offline"), 2)
        peer.delete()
        self.assertFalse(TunnelObservation.objects.exists())
