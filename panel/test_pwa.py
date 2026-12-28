from struct import unpack

from django.contrib.staticfiles import finders
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from .models import User


class PwaTests(SimpleTestCase):
    def assert_icon(self, src, size):
        self.assertTrue(src.startswith("/static/"))
        with open(finders.find(src.removeprefix("/static/")), "rb") as icon:
            header = icon.read(24)
        self.assertEqual(header[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(unpack(">II", header[16:]), (size, size))

    def test_public_manifest_and_launcher_icons(self):
        response = self.client.get("/manifest.webmanifest", secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/manifest+json")
        manifest = response.json()
        self.assertEqual(manifest["name"], "KeenPanel")
        self.assertEqual(manifest["short_name"], manifest["name"])
        self.assertEqual(manifest["id"], reverse("overview"))
        self.assertEqual(manifest["start_url"], reverse("overview"))
        self.assertEqual(manifest["scope"], "/")
        self.assertEqual(manifest["display"], "standalone")
        self.assertCountEqual(
            [(icon["sizes"], icon["purpose"]) for icon in manifest["icons"]],
            [("192x192", "any"), ("512x512", "any"), ("512x512", "maskable")],
        )
        for icon in manifest["icons"]:
            self.assert_icon(icon["src"], int(icon["sizes"].split("x")[0]))

    def test_public_worker_can_revalidate_at_root(self):
        response = self.client.get("/sw.js", secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response["Content-Type"].startswith("text/javascript"))
        self.assertEqual(response["Cache-Control"], "no-cache")
        self.assertFalse(response.cookies)
        self.assertContains(response, "Нет связи с панелью")
        self.assertContains(response, "<title>Нет связи · KeenPanel</title>")
        self.assertContains(response, "<b>KeenPanel</b>")

    def test_login_advertises_installation_assets(self):
        response = self.client.get(reverse("login"), secure=True)
        self.assertContains(response, 'rel="manifest" href="/manifest.webmanifest"')
        self.assertContains(response, 'rel="apple-touch-icon"')
        self.assertContains(response, "<title>Вход · KeenPanel</title>")
        self.assertContains(response, "Keen<span>Panel</span>")
        for key in ("application-name", "apple-mobile-web-app-title"):
            self.assertContains(response, f'name="{key}" content="KeenPanel"')
        for filename, size in (("apple-touch-icon-180.png", 180), ("favicon-32.png", 32)):
            src = "/static/panel/pwa/v1/" + filename
            self.assertContains(response, src)
            self.assert_icon(src, size)
        self.assertTrue(finders.find("panel/pwa/v1/favicon.svg"))
        self.assertTrue(finders.find("panel/pwa.js"))


class InstallationTests(TestCase):
    def test_launch_requires_login_and_settings_offer_install(self):
        self.assertRedirects(self.client.get("/", secure=True), "/login/?next=/",
                             fetch_redirect_response=False)
        self.client.force_login(User.objects.create_user(username="owner"))
        page = self.client.get(reverse("settings"), secure=True)
        self.assertContains(page, "<title>Настройки · KeenPanel</title>")
        self.assertContains(page, "Keen<span>Panel</span>")
        self.assertContains(page, "Установка KeenPanel")
        self.assertContains(page, "Установить приложение", count=1)
        self.assertContains(page, 'id="install-help"', count=1)
