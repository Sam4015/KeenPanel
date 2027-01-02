from datetime import timedelta
from io import StringIO
import json
import socket
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.utils import timezone

from scripts import syslog_trial as launcher
from .management.commands import check_status, interface_syslog as trial
from .models import Connection, PanelEvent, Router, User, WireGuardLease, WireGuardPeer
from .test_wireguard import CONFIG, KEY

KINDS = ["GigabitEthernet", "XGigabitEthernet", "OpkgTun", "Proxy", "Wireguard", "PPPoE"]
DOWN = b'<134>Dec 31 12:00:00 host ndm[123]: Network::Interface::Base: "PPPoE0": interface is down.'
UP = b'Network::Interface::Base: "PPPoE0": interface is up.\r\n'


def rows(status, kinds=KINDS):
    return check_status.normalize_interfaces([
        {"type": kind, "id": kind + "0", "connected": status} for kind in kinds])


@override_settings(**CONFIG, WG_LAN_SLOTS=4)
class InterfaceEvents(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="tester")
        self.router = Router.objects.create(owner=self.owner, name="Тест")
        self.conn = Connection.objects.create(router=self.router, method="direct", endpoint="https://test.invalid")
        self.client.force_login(self.owner)

    def check(self, data, online=True, scheduled=False):
        with patch.object(check_status, "probe_connection", return_value=(online, "5.1")), \
                patch.object(check_status, "probe_system", return_value={"_error": "network"}), \
                patch.object(check_status, "probe_interfaces", return_value={"interfaces": data}):
            check_status.refresh_connection(self.conn, scheduled=scheduled)

    def test_checks_filters_and_ownership(self):
        kinds = KINDS + ["Port", "Vlan", "AccessPoint", "Bridge", "WifiMaster"]
        self.check(rows(True, kinds))
        self.check(rows(False), online=False)
        self.check(rows(None))
        self.check([])
        self.assertFalse(PanelEvent.objects.exists())
        self.check(rows(False, kinds), scheduled=True)
        self.check(rows(False, kinds))
        data = self.client.get("/notifications/", secure=True).json()
        self.assertEqual(data["unread"], 6)
        self.assertEqual({i["interface"] for i in data["items"]}, {"Тест · " + k + "0" for k in KINDS})
        for item in data["items"]:
            self.assertEqual(item["source"], "RCI")
            self.assertEqual(item["text"], "Интерфейс недоступен")
            self.assertTrue(item["url"].endswith(f"?interfaces={self.conn.pk}#network"))
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.client.get("/notifications/", secure=True).json()["items"], [])
        self.client.force_login(self.owner)
        self.client.post("/notifications/", {"action": "clear_all", "last": data["items"][0]["id"]}, secure=True)
        self.check(rows(True, ["PPPoE"]))
        self.assertEqual(PanelEvent.objects.get().text, "Снова доступен")

    def peer(self):
        now = timezone.now()
        WireGuardLease.objects.create(router=self.router, ip="10.77.0.2")
        peer = WireGuardPeer.objects.create(router=self.router, registered=True, public=KEY,
                                            handshake=now, checked_at=now)
        data = rows(True)
        data[-1]["name"] = "ISP"
        Connection.objects.create(router=self.router, method="vpn", wg_peer=peer,
                                  endpoint="https://10.77.0.2:443", interfaces_at=now, interfaces_data=data)
        return trial.selected("tester", "Тест")

    def alerts(self, **payload):
        return self.client.post(f"/routers/{self.router.pk}/interfaces/alerts/", payload,
                                content_type="application/json", secure=True)

    def test_muted_syslog_still_updates_card_without_overwriting_counters_or_replaying_events(self):
        peer = self.peer()
        api = Mock()
        api.request.return_value = [{"id": "Wireguard2", "name": "wg-alias", "type": "Wireguard",
                                     "connected": False, "description": "AWGM WG Server"}]
        trial.baseline(peer, api)
        self.assertEqual(self.alerts(interface="Wireguard2", enabled=False).json()["alerts"], {"wireguard2": False})
        self.assertEqual(trial.accept(peer, ("wireguard2", "online"), timezone.now()), 0)
        base = f"/routers/{self.router.pk}/"
        card = self.client.get(f"{base}?interfaces={peer.rci.pk}", secure=True)
        self.assertContains(card, 'data-status="online" data-interface-type="Wireguard"')
        self.assertContains(card, '<small>Wireguard2</small>')
        self.assertContains(card, 'data-alert-key="wireguard2"')
        self.assertContains(card, 'Включено 0 из 1')
        self.assertEqual(self.client.get(base + "wg/apps/status/", secure=True).json()["interface_states"]
                         ["wireguard2"][0], "online")
        peer.rci.refresh_from_db()
        self.assertEqual(peer.rci.interfaces_data[0]["status_key"], "offline")
        self.alerts(interface="wireguard2", enabled=True)
        self.assertEqual(trial.accept(peer, ("wireguard2", "online"), timezone.now()), 0)
        self.assertFalse(PanelEvent.objects.exists())
        self.assertEqual(trial.accept(peer, ("wireguard2", "offline"), timezone.now()), 1)

    def test_router_alert_default_and_exceptions_across_checks(self):
        self.check(rows(True, ["Wireguard", "PPPoE"]))
        self.assertEqual(self.alerts(all=True, enabled=False).json()["alerts"], {"wireguard0": False, "pppoe0": False})
        self.check(rows(False))
        self.check(rows(True))
        self.assertFalse(PanelEvent.objects.exists())
        alerts = self.alerts(interface="PPPoE0", enabled=True).json()["alerts"]
        self.assertEqual([k for k, v in alerts.items() if v], ["pppoe0"])
        self.check(rows(False))
        self.assertEqual(PanelEvent.objects.get().interface_title, "Тест · PPPoE0")
        self.assertEqual(self.alerts(all=True, enabled=True).json()["alerts"], {k.lower()+"0": True for k in KINDS})
        self.check(rows(True))
        self.assertEqual(PanelEvent.objects.count(), 7)

    def test_router_alerts_validate_owner_and_id(self):
        self.check(rows(True, ["Wireguard", "Port"]))
        self.assertEqual(self.alerts(interface="Port0", enabled=False).status_code, 409)
        self.assertEqual(self.alerts(all=True, enabled="false").status_code, 400)
        self.assertEqual(self.alerts(all=True, interface="wireguard0", enabled=True).status_code, 400)
        self.assertEqual(self.client.get(f"/routers/{self.router.pk}/interfaces/alerts/", secure=True).status_code, 405)
        self.client.force_login(User.objects.create_user(username="other"))
        self.assertEqual(self.alerts(all=True, enabled=False).status_code, 404)
        self.router.refresh_from_db()
        self.assertEqual(self.router.interface_alerts, {})

    def test_udp_changes_merged_with_checks(self):
        peer = self.peer()
        before = timezone.now()
        delivered = []
        reports = []
        accept = trial.accept

        def store(sender, change, at):
            delivered.append(change)
            return accept(peer, change, at)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
                patch.object(trial, "accept", side_effect=store):
            receiver.bind(("127.0.0.1", 0))
            packets = [b"private", DOWN, DOWN, UP]
            for packet in packets:
                sender.sendto(packet, receiver.getsockname())
            result = trial.receive(receiver, SimpleNamespace(ip="127.0.0.1"), 2,
                                   lambda: len(delivered) == 3, reports.append)
        self.assertEqual(result, (4, 2))
        self.assertNotIn("private", str(reports))
        self.assertIn("распознано состояний 3, сопоставлено 3, изменений 2", reports[-1])
        self.assertEqual(accept(peer, ("pppoe0", "offline"), before), 0)
        self.assertIsNone(accept(peer, ("unknown", "offline"), timezone.now()))
        self.check(rows(True))
        items = self.client.get("/notifications/", secure=True).json()["items"]
        self.assertEqual([x["text"] for x in items], ["Снова доступен", "Интерфейс недоступен"])
        self.assertTrue(all(x["source"] == "Syslog" and x["interface"] == "Тест · PPPoE0" for x in items))
        self.assertEqual(accept(peer, ("isp", "offline"), timezone.now()), 1)
        self.check(rows(False, ["PPPoE"]))
        self.assertEqual(PanelEvent.objects.count(), 3)

    def test_description_and_id_share_a_single_state_after_fresh_reading(self):
        peer = self.peer()
        api = Mock()
        api.request.return_value = [{"id": "Wireguard1", "type": "Wireguard", "connected": True,
                                     "description": "TestTunnel"}]
        trial.baseline(peer, api)
        api.request.assert_called_once_with("show/interface")
        self.assertFalse(PanelEvent.objects.exists())
        down = 'Dec 31 12:00:00 Роутер ndm:\tNetwork::Interface::Base: "TestTunnel": interface is down.  '
        up = b'Network::Interface::Wireguard: "Wireguard1": link up.'
        self.assertEqual(trial.accept(peer, trial.parse(down.encode()), timezone.now()), 1)
        self.assertEqual(trial.accept(peer, ("wireguard1", "offline"), timezone.now()), 0)
        self.assertEqual(trial.accept(peer, trial.parse(up), timezone.now()), 1)
        self.assertEqual(list(PanelEvent.objects.order_by("pk").values_list("level", "interface_title")),
                         [("warning", "Тест · TestTunnel (Wireguard1)"),
                          ("success", "Тест · TestTunnel (Wireguard1)")])
        api.request.assert_called_once()

    def test_ambiguous_description_and_unmonitored_type_ignored(self):
        peer = self.peer()
        data = rows(True, ["Wireguard", "Port"])
        for row in data:
            row["description"] = "Example"
        Connection.objects.filter(pk=peer.rci.pk).update(interfaces_data=data)
        self.assertIsNone(trial.accept(peer, ("example", "offline"), timezone.now()))
        self.assertIsNone(trial.accept(peer, ("port0", "offline"), timezone.now()))
        self.assertFalse(PanelEvent.objects.exists())

    def test_trailing_spaces_and_link_layer_notifications(self):
        peer = self.peer()
        prefix = b'[I] Jan 01 10:00:00 ndm: Network::Interface::Base: "Wireguard0": '
        down = prefix + b'interface is down. \r\n'
        up = prefix + b'interface is up. \x00'
        restored = prefix + b'"wireguard" changed "link" layer state "pending" to "running". '
        lost = prefix + b'"wireguard" changed "link" layer state "running" to "pending". '
        for packet in (restored.replace(b'"link"', b'"ipv6"'), lost.replace(b'"link"', b'"conf"'),
                       restored.replace(b'"pending"', b'"running"'), up + b'bad'):
            self.assertIsNone(trial.parse(packet))
        results = [trial.accept(peer, trial.parse(packet), timezone.now())
                   for packet in [down, up, restored, lost, restored]]
        self.assertEqual(results, [1, 1, 0, 1, 1])
        self.assertEqual(list(PanelEvent.objects.order_by("pk").values_list("level", flat=True)),
                         ["warning", "success"] * 2)

    def test_wrong_source_and_unrelated_packets(self):
        for packet in (DOWN + b"\n" + DOWN, b"\xff", b"x" * 2048, b"Interface down", DOWN + b" extra"):
            self.assertIsNone(trial.parse(packet))
        sock = Mock()
        sock.recvfrom.return_value = (DOWN, ("10.77.0.3", 123))
        self.assertEqual(trial.receive(sock, self.peer(), 2, lambda: sock.recvfrom.called, self.fail), (0, 0))

    def test_renamed_router_and_duplicate_names_use_owner_scoped_id(self):
        peer = self.peer()
        self.router.name = "Новый"
        self.router.save(update_fields=["name"])
        with self.assertRaisesMessage(CommandError, "текущее имя"):
            trial.selected("tester", "Тест")
        Router.objects.create(owner=self.owner, name="Новый")
        with self.assertRaisesMessage(CommandError, "--client-id"):
            trial.selected("tester", "Новый")
        other = User.objects.create_user(username="other")
        Router.objects.create(owner=other, name="Чужой")
        with self.assertRaisesMessage(CommandError, "Клиент не найден"):
            trial.selected("other", client_id=self.router.pk)
        with self.assertRaisesMessage(CommandError, "--owner"):
            trial.selected("missing", client_id=self.router.pk)
        with patch.object(trial, "temporary_sender") as sender:
            output = StringIO()
            call_command("interface_syslog", "--owner", "tester", "--list", stdout=output)
            self.assertIn(f"ID {self.router.pk} · 'Новый' · {peer.ip}", output.getvalue())
            self.assertNotIn("Чужой", output.getvalue())
            self.assertNotIn(KEY, output.getvalue())
            output = StringIO()
            call_command("interface_syslog", "--owner", "tester", "--client-id", str(self.router.pk), stdout=output)
            self.assertEqual(json.loads(output.getvalue()), [peer.ip, trial.identity(peer)])
            sender.assert_not_called()

    def test_specific_reasons_before_contacting_router(self):
        with self.assertRaisesMessage(CommandError, "не настроен туннель"):
            trial.selected("tester", "Тест")
        peer = self.peer()
        peer.rci.delete()
        with self.assertRaisesMessage(CommandError, "Не настроен доступ RCI"):
            trial.selected("tester", "Тест")
        WireGuardPeer.objects.filter(pk=peer.pk).update(enabled=False)
        with self.assertRaisesMessage(CommandError, "отключён"):
            trial.selected("tester", "Тест")

    def test_profile_changed(self):
        peer = self.peer()
        with self.assertRaises(CommandError):
            trial.selected("different", "Тест")
        WireGuardPeer.objects.filter(pk=peer.pk).update(enabled=False)
        with self.assertRaises(CommandError):
            trial.accept(peer, trial.parse(DOWN), timezone.now())

    def test_sender_limited_to_one_temporary_destination(self):
        peer = self.peer()
        empty = {"hostname": "router"}
        live = {"log": {"server": [{"address": "10.77.0.1", "port": 5514}]}}
        command = "system log server 10.77.0.1:5514"
        with patch.object(trial, "RouterRCI") as api:
            request = api.return_value.request
            request.side_effect = [live]
            with self.assertRaises(CommandError), trial.temporary_sender(peer):
                self.fail()
            request.assert_called_once_with("show/rc/system")
            devices = [{"id": "PPPoE0", "type": "PPPoE", "connected": True}]
            for replies, error in (([empty, devices, {}, live, {}, empty], ValueError),
                                   ([empty, devices, TimeoutError(), {}, empty], TimeoutError)):
                request.reset_mock()
                request.side_effect = replies
                with self.assertRaises(error), trial.temporary_sender(peer):
                    raise ValueError
                self.assertEqual([c for c in request.call_args_list if c.args[0] == ""],
                                 [call("", command), call("", "no " + command)])

    def test_scoped_firewall_cleanup_on_failure(self):
        response = {"nftables": [{"rule": {"comment": "unrelated", "handle": 1}},
                                 {"rule": {"comment": "kp_syslog_abcd", "handle": 9}}]}
        with patch.object(launcher.secrets, "token_hex", return_value="abcd"), \
                patch.object(launcher, "nft") as nft, \
                patch.object(launcher.subprocess, "check_output", return_value=json.dumps(response)):
            with self.assertRaises(ValueError), launcher.permit("wg-panel", "10.77.0.2", "10.77.0.1"):
                raise ValueError
        setup, cleanup = [c.args[0] for c in nft.call_args_list]
        self.assertIn("10.77.0.2 timeout 12m", setup)
        self.assertIn('iifname "wg-panel" ip saddr @kp_syslog_abcd ip daddr 10.77.0.1 udp dport 5514', setup)
        self.assertIn("input handle 9", cleanup)
        self.assertNotIn("handle 1", cleanup)
        self.assertIn("delete set inet keen_wg_panel kp_syslog_abcd", cleanup)
