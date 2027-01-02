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
        response = self.client.get(self.path, secure=True)
        self.assertContains(response, 'data-device-filter="unknown"', count=1)
        self.assertContains(response, 'data-status="unknown" data-ip=', count=1)

    def test_device_types_from_saved_names_without_router_access(self):
        expected = {
            "iPad": "Планшет", "iPhone": "Смартфон", "Lenovo xiaoxin pro14": "Ноутбук",
            "roborock-vacuum": "Робот-пылесос", "Tanix w2": "ТВ-приставка", "TCL c7k": "Телевизор",
            "MacBook Air": "Ноутбук", "Galaxy A54": "Смартфон", "Mi Box": "ТВ-приставка",
            "iPhone SE": "Смартфон", "iPad mini": "Планшет", "Galaxy_Tab_S9": "Планшет",
            "Xiaomi-Android-TV-Box": "ТВ-приставка", "LGwebOSTV": "Телевизор", "Xbox": "Игровая консоль",
            "8c:35:92:57:fb:d8 - Основная - 2026-11-21 18:50": "", "Android": "", "Xiaomi": "", "headphones": "",
        }
        hosts = [dict(HOST, name=name, mac=f"02:00:00:00:ab:{i:02x}", active=i < 5)
                 for i, name in enumerate(expected)]
        net.save_snapshot(self.c, self.now, net.normalize(hosts, []))
        with patch("panel.traffic.exchange") as exchange:
            devices = net.dashboard(self.c)["lan"]["devices"]
            self.assertEqual({d["name"]: d["kind"] for d in devices}, expected)
            page = self.client.get(self.path, secure=True)
            self.assertContains(page, "Тип устройства", count=sum(bool(v) for v in expected.values()))
            self.assertContains(page, "Робот-пылесос")
            exchange.assert_not_called()

    def test_router_type_precedes_name_and_hostname_hint(self):
        host = dict(HOST, name="Кухня", hostname="private-iPhone-12")
        row = net.normalize([host], [])[MAC]
        self.assertNotIn("private", str(row))
        self.assertEqual(net.device_type(row), ("Смартфон", "phone", True))
        row.update(name="Galaxy Tab S9", kind="unknown")
        self.assertEqual(net.device_type(row), ("Планшет", "tablet", True))
        row["kind"] = "Laptop"
        self.assertEqual(net.device_type(row), ("Ноутбук", "laptop", False))
        row["kind"] = "Сетевой принтер"
        self.assertEqual(net.device_type(row), ("Сетевой принтер", "printer", False))
        row["kind"] = "Домофон"
        self.assertEqual(net.device_type(row), ("Домофон", "globe", False))

    def test_device_type_is_scoped_to_the_current_network_and_day(self):
        office = Router.objects.create(owner=self.owner, name="Second network")
        other = Connection.objects.create(router=office, name="Router")
        # A private MAC may occur in multiple unrelated networks.
        host = dict(HOST, name="Гостиная")
        station = {"mac": MAC, "hostname": "IP-Camera-7"}
        net.save_snapshot(self.c, self.now-60, net.normalize([host], [station]))
        net.save_snapshot(other, self.now-60, net.normalize([dict(host, hostname="Office-LaserJet")], []))
        for connection in (self.c, other):
            net.save_snapshot(connection, self.now, net.normalize([dict(host, active=False)], []))
        self.assertEqual(net.dashboard(self.c)["lan"]["devices"][0]["kind"], "Камера")
        self.assertEqual(net.dashboard(other)["lan"]["devices"][0]["kind"], "Принтер")
        samples = list(self.c.network_snapshots.order_by("stamp"))
        self.assertEqual(net.inventory(samples, self.now-30)["devices"][0]["kind"], "")

    def test_other_network_names_and_generic_device_types(self):
        for name, kind in [
            ("home-DiskStation", "Сетевое хранилище"), ("Yandex-Station-Max", "Колонка"),
            ("SM-G991B", "Смартфон"), ("SM-T510", "Планшет"), ("Apple-Watch", "Умные часы"),
            ("офисный_ПК", "Компьютер"), ("камера-подъезд", "Камера"), ("Office-Chromebook", "Ноутбук"),
            ("Устройство", ""), ("Samsung", ""), ("192.168.1.42", ""),
        ]:
            with self.subTest(name=name):
                self.assertEqual(net.device_type({"name": name})[0], kind)
        for placeholder in ("unknown device", "не определён", "0"):
            self.assertFalse(net.device_type({"name": "Кухня", "kind": placeholder}).label)
        station = {"mac": MAC, "device-type": "printer"}
        row = net.normalize([dict(HOST, **{"device-type": "unknown"})], [station])[MAC]
        self.assertEqual(net.device_type(row), ("Принтер", "printer", False))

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
        self.assertFalse(result["wan_day"]["partial"])
        self.assertEqual([(p["amount"], p["online"]) for p in result["points"]], [(125, 5)]*8)
        lan = result["lan"]
        self.assertEqual([d["name"] for d in lan["top"]], ["Test5", "Test4", "Test3"])
        self.assertEqual((lan["rest"], lan["total"], lan["partial"]), ("40 Б", "160 Б", False))
        self.assertNotIn("Foreign", str(result))
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.get(self.path, secure=True).status_code, 404)
        self.c.delete()
        self.assertEqual(NetworkSnapshot.objects.get().connection, other)

    def test_accumulated_ethernet_does_not_require_daily_history(self):
        self.c.interfaces_data = normalize_interfaces([
            dict(UPLINK, id="GigabitEthernet1", type="GigabitEthernet", name="ISP",
                 description="Подключение Ethernet"),
            dict(UPLINK, id="OpkgTun18", type="OpkgTun", name="usque", defaultgw=True),
        ])
        self.c.save()
        traffic.record(self.c, {"GigabitEthernet::ISP": [499040000000, 61090000000],
                                "OpkgTun::usque": [121810000000, 1130000000]}, self.now)
        with patch("panel.traffic.exchange") as exchange:
            page = self.client.get(self.path, secure=True)
            self.assertContains(page, "560,13 ГБ")
            self.assertContains(page, "С подключения")
            self.assertContains(page, "Учтён в WAN", count=1)
            self.assertContains(page, "OpkgTun::usque")
            self.assertNotContains(page, "За 24 часа")
            exchange.assert_not_called()
        self.assertFalse(TrafficWatch.objects.exists())

    def test_independent_uplinks_include_backups_but_not_tunnels_or_local_ports(self):
        rows = [dict(UPLINK, id=t+"0", type=t, name=t, defaultgw=True)
                for t in ("Wireguard", "AmneziaWG", "OpkgTun", "Proxy", "Bridge", "Port",
                          "AccessPoint", "WifiMaster", "OpenVPN", "PPTP", "L2TP")]
        rows += [dict(UPLINK, id="GigabitEthernet1", type="GigabitEthernet", name="ISP", defaultgw=True),
                 dict(UPLINK, id="GigabitEthernet2", type="GigabitEthernet", name="Second"),
                 dict(UPLINK, id="UsbLte0", type="UsbLte", name="LTE", connected=False),
                 dict(UPLINK, id="WifiMaster0/WifiStation0", type="WifiStation", name="WISP"),
                 dict(UPLINK, id="GigabitEthernet0", type="GigabitEthernet", name="Home",
                      **{"security-level": "private"})]
        self.c.interfaces_data = normalize_interfaces(rows)
        self.c.hide_inactive_interfaces = True
        self.c.hidden_interface_groups = ["WifiStation"]
        self.c.save()
        keys = {"GigabitEthernet::ISP", "GigabitEthernet::Second", "UsbLte::LTE", "WifiStation::WISP"}
        for i in range(9):
            ts = self.now - (8-i)*net.STEP
            traffic.record(self.c, {key: [1000+i*10, 500+i*5] for key in traffic.interface_map(self.c)}, ts)
        with patch.object(net, "time", return_value=self.now):
            result = net.dashboard(self.c)
        self.assertEqual(result["wan_keys"], keys)
        self.assertEqual(result["wan"]["incoming"], 4*1080)
        self.assertEqual(result["wan"]["outgoing"], 4*540)
        self.assertEqual(result["wan_day"], {"total": "480 Б", "partial": False})
        self.assertEqual([p["amount"] for p in result["points"]], [60]*8)
        page = self.client.get(self.path, secure=True)
        self.assertContains(page, "Подключений · 4")
        self.assertContains(page, "Учтён в WAN", count=4)
        self.assertContains(page, "6,48 КБ")
        self.assertContains(page, "480 Б")

    def test_pppoe_vlan_and_ethernet_share_one_counter(self):
        self.c.interfaces_data = normalize_interfaces([
            dict(UPLINK, id="GigabitEthernet1", name="ISP", type="GigabitEthernet"),
            dict(UPLINK, id="GigabitEthernet1/Vlan24", name="Tagged", type="Vlan"),
            dict(UPLINK, via={"id": "Tagged"}),
            dict(UPLINK, id="Ethernet2", name="Other", type="Ethernet"),
        ])
        keys = {WAN, "Ethernet::Other"}
        for i in range(2):
            traffic.record(self.c, {key: [100+i*10, 5] for key in traffic.interface_map(self.c)},
                           self.now - (1-i)*net.STEP)
        result = net.dashboard(self.c)
        self.assertEqual(result["wan_keys"], keys)
        self.assertFalse(result["wan_ambiguous"])
        self.assertEqual(result["wan"]["total"], "230 Б")
        self.assertEqual(result["wan_day"], {"total": "20 Б", "partial": True})
        self.c.interfaces_data[2].pop("parent")
        result = net.dashboard(self.c)
        self.assertTrue(result["wan_ambiguous"])
        self.assertEqual(result["wan_keys"], {WAN})
        self.assertEqual(result["wan"]["total"], "115 Б")

    def test_missing_counters_and_resets_are_per_line(self):
        self.c.interfaces_data = normalize_interfaces([UPLINK, dict(UPLINK, id="UsbQmi0", name="SIM", type="UsbQmi")])
        sim = "UsbQmi::SIM"
        traffic.record(self.c, {WAN: [0, 0]}, self.now-3*net.STEP)
        result = net.dashboard(self.c)
        self.assertEqual(result["wan"]["total"], "0 Б")
        self.assertTrue(result["wan"]["partial"])
        self.assertNotIn("wan_day", result)
        traffic.record(self.c, {WAN: [80, 20], sim: [100, 100]}, self.now-2*net.STEP)
        traffic.record(self.c, {WAN: [5, 1], sim: [120, 110]}, self.now-net.STEP)
        traffic.record(self.c, {WAN: [6, 2], sim: [122, 111]}, self.now)
        # Without a network snapshot the chart ends at the current second.
        with patch.object(net, "time", return_value=self.now):
            result = net.dashboard(self.c)
        self.assertEqual(result["wan"]["total"], "241 Б")
        self.assertEqual(result["wan_day"], {"total": "135 Б", "partial": True})
        self.assertEqual([p["amount"] for p in result["points"][-3:]], [100, 30, 5])
        self.assertEqual([p["partial"] for p in result["points"][-3:]], [True, True, False])
        with patch.object(net, "time", return_value=self.now + 1):
            self.assertTrue(net.dashboard(self.c)["points"][-1]["partial"])

    def test_two_pppoe_sessions_do_not_depend_on_the_default_route(self):
        self.c.interfaces_data = normalize_interfaces([UPLINK, dict(UPLINK, name="Second", id="PPPoE1")])
        for default in (False, True):
            self.c.interfaces_data[1]["default_route"] = default
            self.assertEqual(net.dashboard(self.c)["wan_keys"], {WAN, "PPPoE::Second"})

    def test_missing_periods_reset_and_reboot(self):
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
