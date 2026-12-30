"""Network planning never needs system privileges or actual VPN credentials."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from scripts import install_network as planner

spec = importlib.util.spec_from_file_location("smoke", Path(planner.__file__).with_name("wg-smoke.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(planner, "CONFIG_DIR", self.directory))
        self.info = planner.Inventory()
        self.free = self.enterContext(patch.object(planner, "available", return_value=True))

    def test_clean_server(self):
        self.info.add("default")
        self.info.add("0.0.0.0/0")
        self.info.add("2001:db8::/32")
        self.assertEqual(planner.choose(self.info), (planner.DEFAULT, 51871))
        self.assertEqual([call.args[0] for call in self.free.call_args_list], list(range(51871, 51903)))

    def test_nested_routes_and_busy_end_of_range(self):
        self.info.add("10.77.0.111/32")
        self.info.add("10.77.1.0/25")
        self.free.side_effect = lambda port, kind: port not in (51902, 51910)
        net, port = planner.choose(self.info)
        self.assertEqual((str(net), port), ("10.77.2.0/24", 51911))
        self.info.add("10.0.0.0/8")
        self.assertEqual(str(planner.choose(self.info)[0]), "172.16.0.0/24")
        self.info.nets.update(planner.PRIVATE)
        with self.assertRaisesRegex(RuntimeError, "подсети"):
            planner.choose(self.info)

    def test_resume_keeps_plan_and_tolerates_own_port_only(self):
        plan = (ipaddress.ip_network("10.80.0.0/24"), 52000)
        self.free.side_effect = lambda port, kind: port != 52000
        self.assertEqual(planner.choose(self.info, plan, active=True), plan)
        with self.assertRaisesRegex(RuntimeError, "UDP"):
            planner.choose(self.info, plan)
        self.info.udp.add(52031)
        with self.assertRaisesRegex(RuntimeError, "UDP"):
            planner.choose(self.info, plan, active=True)
        self.info.add("10.80.0.0/16")
        with self.assertRaisesRegex(RuntimeError, "Сохранённая"):
            planner.choose(self.info, plan, active=True)

    def test_stopped_awg_interface(self):
        path = self.directory / "awg0.conf"
        path.write_text("[Interface]\nAddress=10.77.0.1/24, fd00::1/64\nListenPort = 51871 # old VPN\n"
                        "PostUp = never executed\n[Peer]\nAllowedIPs=0.0.0.0/0\n")
        planner.saved_interfaces(self.info)
        self.assertTrue(self.info.awg)
        self.assertEqual(planner.choose(self.info), (ipaddress.ip_network("10.77.1.0/24"), 51872))
        path.rename(self.directory / "wg-panel.conf")
        with self.assertRaisesRegex(RuntimeError, "wg-panel"):
            planner.saved_interfaces(self.info)

    def test_reserved_names(self):
        for name in ("wg-panel", "kwg-lan-31"):
            with patch.object(planner, "read", return_value=json.dumps([{"ifname": name}])), \
                    self.assertRaisesRegex(RuntimeError, name):
                planner.interfaces(self.info)

    def test_addresses_without_prefix_route_and_existing_awg(self):
        links = [{"ifname": "vpn", "linkinfo": {"info_kind": "amneziawg"}}]
        routes = [{"dst": "default"}, {"dst": "10.77.0.0/24", "dev": "wg-panel"}]
        addresses = [{"ifname": "vpn", "addr_info": [{"local": "10.77.1.1", "prefixlen": 24}]}]
        with patch.object(planner, "read", side_effect=map(json.dumps, [links, routes, addresses])):
            self.assertTrue(planner.interfaces(self.info, active=True))
        self.assertEqual(self.info.nets, {ipaddress.ip_network("10.77.1.0/24")})

    def test_docker_ipam_ports_and_namespace(self):
        # Direct NAT without docker-proxy, dynamic mapping and a stopped container.
        containers = [["/amnezia-awg", "vpn", 55, {"443/udp": [{"HostPort": "51902"}]},
                       {"80/tcp": [{"HostPort": "8000"}], "443/udp": [{"HostPort": "0"}]}],
                      ["/other", "demo", 0, {"123/udp": [{"HostPort": "51903"}]}, None]]
        results = ["abc", '[{"Subnet":"10.77.0.0/24"}]\nnull', "123\n456",
                   "\n".join(map(json.dumps, containers)), '[{"ifname":"awg0"}]',
                   '[{"dst":"10.77.1.0/24"}]', '[]']
        with patch.object(planner, "DOCKER") as sock, patch.object(planner, "read", side_effect=results) as read, \
                patch.object(Path, "stat") as stat:
            sock.__str__.return_value = "/var/run/docker.sock"
            stat.side_effect = [type("Stat", (), {"st_ino": i}) for i in [1, 2]]
            planner.docker(self.info)
            self.assertEqual(read.call_args_list[-1].args[:3], ("nsenter", "--net=/proc/55/ns/net", "--"))
        self.assertTrue(self.info.docker_awg)
        self.assertIn(8000, self.info.tcp)
        self.assertEqual(planner.choose(self.info), (ipaddress.ip_network("10.77.2.0/24"), 51904))

    def test_block_conflicts_before_setup(self):
        with patch.object(planner, "interfaces"), patch.object(planner, "docker"), \
                patch.object(planner.shutil, "which", return_value=None):
            self.free.side_effect = lambda port, kind: port != 443
            with self.assertRaisesRegex(RuntimeError, "443"):
                planner.plan("initial")
        def lan(info, active):
            info.add("192.168.1.0/24")
        with patch.object(planner, "interfaces", lan), self.assertRaisesRegex(RuntimeError, "192.168.1.1"):
            planner.plan("initial")

    def test_no_ports_fit(self):
        self.info.udp.update(range(1024, 65536, 32))
        with self.assertRaisesRegex(RuntimeError, "32 UDP"):
            planner.choose(self.info)


class HostChecks(unittest.TestCase):
    def test_busy_ipv4_and_ipv6_udp(self):
        for family, address in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
            try:
                sock = self.enterContext(socket.socket(family, socket.SOCK_DGRAM))
                sock.bind((address, 0))
            except OSError:
                if family == socket.AF_INET6:
                    continue
                raise
            self.assertFalse(planner.available(sock.getsockname()[1], socket.SOCK_DGRAM))

    def test_probe_rejects_lost_awg2_fields(self):
        with patch.object(smoke, "require_empty_namespace"), patch.object(smoke, "run") as run:
            run.side_effect = ["", "key", "public", "", "S1 = 32"]
            with self.assertRaisesRegex(RuntimeError, "2.0"):
                smoke.probe("/usr/bin/awg")
            self.assertIn("S4 =", run.call_args_list[3].kwargs["data"])
            self.assertEqual(run.call_args_list[3].args[2], "kp-check")
