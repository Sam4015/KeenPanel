from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import tempfile
from unittest.mock import patch, Mock

from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.utils import timezone

from deploy.wireguard import hub, syslog_rules
from . import syslog_monitor as monitor
from .management.commands import wg_syslog
from .models import Connection, PanelEvent, Router, User, WireGuardLease, WireGuardPeer
from .test_interface_events import DOWN, UP, rows
from .test_wireguard import CONFIG, KEY, SERVER
from .wg_firewall import sync_firewalls

OTHER = "192.168.1.90:514"
TARGET = "10.77.0.1:5514"
BOUND = {("wg-panel", "10.77.0.2"), ("kwg-lan-1", "10.77.0.3")}


class RouterAPI:
    def __init__(self):
        self.live = {"system": {"hostname": "office", "log": {"server": [OTHER]}},
                     "ip": {"active": True}, "interface": {"PPPoE0": {}}}
        self.startup = deepcopy(self.live)
        self.commands = []
        self.saves = 0

    def request(self, path, command=None):
        if command:
            self.commands.append(command)
            servers = self.live["system"]["log"]["server"]
            if command == "system log server " + TARGET:
                servers.append(TARGET)
            elif command == "no system log server " + TARGET:
                servers.remove(TARGET)
            else:
                raise AssertionError
            return {}
        if path == "show/interface":
            return [{"id": "PPPoE0", "type": "PPPoE", "connected": True}]
        return deepcopy({"show/rc/system": self.live["system"], "show/sc/system": self.startup["system"],
                         "show/rc": self.live, "show/sc": self.startup}[path])

    def exchange(self, path, command):
        assert not path and command == {"system": {"configuration": {"save": {}}}}
        self.startup = deepcopy(self.live)
        self.saves += 1


@override_settings(**CONFIG, WG_LAN_SLOTS=4)
class MonitorTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="tester")
        self.client.force_login(self.owner)
        self.peer = self.create(self.owner, 2, KEY)
        self.api = RouterAPI()
        self.connect = self.enterContext(patch("panel.syslog_monitor.RouterRCI", return_value=self.api))
        self.path = "/settings/syslog/"
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(override_settings(KEEN_WG_LOCK=Path(folder)/"lock"))

    def create(self, owner, index, key):
        router = Router.objects.create(owner=owner, name=f"Router {index}")
        ip = f"10.77.0.{index}"
        WireGuardLease.objects.create(router=router, ip=ip)
        now = timezone.now()
        peer = WireGuardPeer.objects.create(router=router, public=key, registered=True,
                                            handshake=now, checked_at=now)
        Connection.objects.create(router=router, wg_peer=peer, method="vpn", interfaces_at=now,
                                  endpoint=f"https://{ip}:443", status="online", interfaces_data=rows(True))
        return peer

    def switch(self, value):
        self.assertEqual(self.client.post(self.path, {"enabled":value}, secure=True).status_code, 302)

    def test_owner_opt_in_and_new_peers_and_safe_cleanup(self):
        monitor.reconcile(BOUND)
        self.connect.assert_not_called()
        self.assertEqual(self.client.get(self.path, secure=True).status_code, 405)
        self.assertEqual(self.client.post(self.path, {}, secure=True).status_code, 400)
        self.switch("on")
        self.connect.assert_not_called()
        monitor.reconcile(BOUND)
        monitor.reconcile(BOUND)
        self.peer.refresh_from_db()
        self.assertEqual(self.peer.syslog_state, "active")
        self.assertEqual(self.api.commands, ["system log server " + TARGET])
        self.assertContains(self.client.get("/settings/", secure=True), "Настроено 1 из 1")
        new = self.create(self.owner, 3, SERVER)
        self.create(User.objects.create_user(username="other"), 4, "c"*44)
        api = self.connect.return_value = RouterAPI()
        monitor.reconcile(BOUND | {("kwg-lan-2", "10.77.0.4")})
        self.assertEqual(self.connect.call_count, 2)
        new.refresh_from_db()
        self.assertEqual(new.syslog_target, TARGET)
        self.assertNotContains(self.client.get("/settings/", secure=True), "Router 4")
        self.switch("off")
        self.connect.side_effect = lambda peer, **kw: self.api if peer.pk == self.peer.pk else api
        monitor.reconcile(BOUND)
        for instance in (self.api, api):
            self.assertEqual(instance.commands[-1], "no system log server " + TARGET)
            self.assertEqual(instance.startup["system"]["log"]["server"], [OTHER])
            self.assertEqual(instance.saves, 2)

    def test_out_of_range_lease_and_failed_login_do_not_block_other_clients(self):
        self.switch("on")
        self.create(self.owner, 99, SERVER)
        other = self.create(self.owner, 3, "c"*44)
        def connect(peer, **kwargs):
            if peer.pk == self.peer.pk:
                raise TimeoutError
            return self.api

        self.connect.side_effect = connect
        monitor.reconcile(BOUND)
        monitor.reconcile(BOUND)
        self.assertEqual(self.connect.call_count, 2)
        other.refresh_from_db()
        self.assertEqual(other.syslog_state, "active")
        self.assertEqual(WireGuardPeer.objects.filter(syslog_state="error").count(), 2)
        WireGuardPeer.objects.filter(pk=self.peer.pk).update(
            syslog_checked_at=timezone.now() - timedelta(minutes=16))
        monitor.reconcile(BOUND)
        self.assertEqual(self.connect.call_count, 3)

    def test_manual_match_and_unknown_layout_never_modified(self):
        self.switch("on")
        self.api.live["system"]["log"]["server"].append(TARGET)
        monitor.reconcile(BOUND)
        self.peer.refresh_from_db()
        self.assertEqual(self.peer.syslog_state, "manual")
        self.switch("off")
        monitor.reconcile(BOUND)
        self.switch("on")
        self.api.live["system"]["log"]["server"] = {"unrecognized": True}
        monitor.reconcile(BOUND)
        self.assertFalse(self.api.commands)
        self.assertFalse(self.api.saves)
        self.peer.refresh_from_db()
        self.assertEqual(self.peer.syslog_state, "error")

    def test_busy_port_offline_and_unrelated_pending_edits(self):
        self.switch("on")
        monitor.reconcile(set())
        self.connect.assert_not_called()
        self.api.live["ip"]["other"] = "unsaved"
        monitor.reconcile(BOUND)
        self.peer.refresh_from_db()
        self.assertEqual(self.peer.syslog_state, "volatile")
        self.assertEqual(self.api.saves, 0)
        self.switch("off")
        WireGuardPeer.objects.update(handshake=None)
        monitor.reconcile(BOUND)
        self.assertEqual(len(self.api.commands), 1)
        WireGuardPeer.objects.update(handshake=timezone.now())
        monitor.reconcile(BOUND)
        self.assertEqual(self.api.commands[-1], "no system log server " + TARGET)

    def test_remove_before_delete(self):
        self.switch("on")
        monitor.reconcile(BOUND)
        WireGuardPeer.objects.update(deleting=True)
        with patch("panel.wireguard.reconcile", return_value={"public":SERVER,"stats":{}}):
            sync_firewalls(self.peer.pk)
        self.assertEqual(self.api.commands[-1], "no system log server " + TARGET)
        self.assertFalse(Router.objects.filter(pk=self.peer.router_id).exists())

    def test_receipt_requires_scope_and_current_profile(self):
        self.switch("on")
        sources = {("wg-panel", self.peer.ip): self.peer}
        for dev, ip in [("wg-panel", "10.77.0.3"), ("kwg-lan-1", self.peer.ip)]:
            wg_syslog.process(sources, dev, ip, DOWN)
        self.assertFalse(PanelEvent.objects.exclude(interface_title="").exists())
        for data in [DOWN, DOWN, UP]:
            wg_syslog.process(sources, "wg-panel", self.peer.ip, data)
        self.switch("off")
        with self.assertRaises(CommandError):
            wg_syslog.process(sources, "wg-panel", self.peer.ip, DOWN)
        self.assertEqual(list(PanelEvent.objects.filter(state="syslog").order_by("pk")
                              .values_list("level", flat=True)), ["warning","success"])
        self.connect.assert_not_called()

    def test_bind_only_wanted_devices_then_close(self):
        self.switch("on")
        selector = Mock()
        sockets = {}
        with patch.object(wg_syslog.socket, "socket") as factory:
            sources = wg_syslog.refresh(selector, sockets)
            self.assertEqual(list(sources), [("wg-panel", self.peer.ip)])
            factory.return_value.bind.assert_called_once_with(("10.77.0.1",5514))
            self.switch("off")
            self.assertFalse(wg_syslog.refresh(selector, sockets))
            factory.return_value.close.assert_called_once()

    def test_scoped_rules(self):
        rules = syslog_rules.rules(vars(hub), ["10.77.0.0/24", 51871, 2, "192.168.1.1"])
        self.assertEqual(len(rules), 2)
        self.assertIn('iifname "kwg-lan-1" ip saddr 10.77.0.3 ip daddr 10.77.0.1 udp dport 5514',rules[1])
        self.assertFalse(syslog_rules.rules(vars(hub), ["10.77.0.0/24",5514,0,""]))

    @override_settings(WG_PORT=5513)
    def test_reserved_transport_range_blocks_syslog(self):
        self.switch("on")
        with patch.object(wg_syslog.socket, "socket") as factory:
            self.assertFalse(wg_syslog.refresh(Mock(), {}))
            factory.assert_not_called()

    def test_loopback_udp_transitions(self):
        import selectors
        import socket
        from ipaddress import IPv4Network
        if not hasattr(socket, "SO_BINDTODEVICE"):
            self.skipTest("Linux socket binding required")
        self.switch("on")
        WireGuardLease.objects.update(ip="127.0.0.2")
        sockets = {}
        with (patch.object(wg_syslog, "device", return_value="lo"),
              patch.object(wg_syslog, "network", return_value=IPv4Network("127.0.0.0/24")),
              patch.object(wg_syslog, "PORT", 0), selectors.DefaultSelector() as selector,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender):
            sources = wg_syslog.refresh(selector, sockets)
            self.assertIn("lo", sockets)
            receiver = sockets["lo"]
            self.addCleanup(receiver.close)
            sender.bind(("127.0.0.2", 0))
            for data in [DOWN, DOWN, UP]:
                sender.sendto(data, receiver.getsockname())
                ready = selector.select(1)
                self.assertEqual(len(ready), 1)
                key, _ = ready[0]
                packet, (ip, _) = key.fileobj.recvfrom(1025)
                wg_syslog.process(sources, key.data, ip, packet)
            self.assertEqual(list(PanelEvent.objects.filter(state="syslog").order_by("pk")
                                  .values_list("level", flat=True)), ["warning", "success"])
            self.switch("off")
            self.assertFalse(wg_syslog.refresh(selector, sockets))
            self.assertEqual(receiver.fileno(), -1)
