"""Nonprivileged checks for the hub maintenance safety boundaries."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

from scripts import hub_maintenance as maintenance


class HubMaintenanceTests(unittest.TestCase):
    def test_legacy_archive_modes_are_tightened_before_validation(self):
        with TemporaryDirectory() as tmp:
            app = Path(tmp).resolve()
            (app/".venv").mkdir()
            (app/"panel").mkdir()
            (app/"manage.py").touch()
            (app/"panel").chmod(0o775)
            (app/"manage.py").chmod(0o664)
            # Simulate root ownership on an unprivileged test runner.
            lstat = Path.lstat
            def root_stat(path):
                info = lstat(path)
                return Mock(st_uid=0, st_gid=0, st_mode=info.st_mode, st_nlink=info.st_nlink)
            with patch.object(Path, "lstat", root_stat):
                with self.assertRaises(RuntimeError):
                    maintenance.check_release_paths(app)
                with patch.object(maintenance, "LEGACY", app):
                    maintenance.check_release_paths(app)
                    maintenance.check_release_paths(app)
                    self.assertEqual((app/"panel").stat().st_mode & 0o777, 0o755)
                    self.assertEqual((app/"manage.py").stat().st_mode & 0o777, 0o644)
                    (app/"panel").chmod(0o777)
                    with self.assertRaises(RuntimeError):
                        maintenance.check_release_paths(app)
                    (app/"panel").chmod(0o755)
                    (app/"scripts").symlink_to(app/"panel")
                    with self.assertRaises(RuntimeError):
                        maintenance.check_release_paths(app)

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
