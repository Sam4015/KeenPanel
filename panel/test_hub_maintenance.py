"""Nonprivileged checks for the hub maintenance safety boundaries."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

from scripts import hub_maintenance as maintenance


class HubMaintenanceTests(unittest.TestCase):
    def test_check_and_wrong_domain_do_not_stop_services(self):
        hub = Mock(host="panel.example.org")
        with patch.object(maintenance, "removal_plan"), patch.object(maintenance, "backup_dir") as backup, \
                patch("builtins.input", return_value="other.example.org"), patch("builtins.print"):
            maintenance.remove(hub, True)
            with self.assertRaisesRegex(RuntimeError, "отменено"):
                maintenance.remove(hub, False)
            backup.assert_not_called()
            hub.pause.assert_not_called()

    def test_no_automatic_removal_for_custom_layout_or_wildcard_proxy(self):
        for root, origins in [(Path("/srv/custom"), True), (maintenance.STANDARD, False)]:
            with self.assertRaisesRegex(RuntimeError, "штатной"):
                maintenance.removal_plan(Mock(app=root, origins=origins))

    def test_only_exact_tagged_udp_rules_in_the_installed_range(self):
        protected = ("[ 1] 51871/udp ALLOW IN Anywhere # vpn\n"
                     "[ 2] 51871/tcp ALLOW IN Anywhere # keen-wg-panel\n"
                     "[ 3] 51903/udp ALLOW IN Anywhere # keen-wg-panel\n"
                     "[ 4] 51871/udp ALLOW IN Anywhere # keen-wg-panel-other\n")
        ours = "[ 5] 51871/udp ALLOW IN Anywhere # keen-wg-panel\n"
        extra = "[ 6] 51872:51902/udp (v6) ALLOW IN Anywhere (v6) # keen-wg-panel\n"
        with patch.object(maintenance.shutil, "which", return_value="/usr/sbin/ufw"), \
                patch.object(maintenance, "run", side_effect=[protected+ours+extra, "", protected+ours, "", protected]) as run:
            maintenance.firewall_cleanup(51871, 32)
        status = call("ufw", "status", "numbered")
        self.assertEqual(run.call_args_list, [status, call("ufw", "--force", "delete", "6"),
                                              status, call("ufw", "--force", "delete", "5"), status])

    def test_refuse_newer_database_before_stopping_any_service(self):
        hub = Mock(app=maintenance.SOURCE, origins=False)
        with patch.object(maintenance, "trusted"), patch.object(maintenance, "database", return_value={"9999_future"}):
            with self.assertRaisesRegex(RuntimeError, "новее"):
                maintenance.update(hub)
        hub.pause.assert_not_called()

    def test_foreign_certificate_not_in_removal_plan(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"https").mkdir()
            (root/"https/1.names").write_text("aaa\nbbb\n")
            (root/"live/keenpanel-apps-1").mkdir(parents=True)
            with patch.object(maintenance, "CONF", root), patch.object(maintenance, "LETSENCRYPT", root), \
                    patch.object(maintenance, "trusted"), patch.object(maintenance, "run",
                        return_value="DNS:aaa.panel.example.org, DNS:other.example.org"):
                with self.assertRaisesRegex(RuntimeError, "сертификата"):
                    list(maintenance.application_certs("panel.example.org"))
