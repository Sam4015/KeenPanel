"""Optional Chromium smoke test. Run with Playwright using python manage.py test tools.motion."""
from shutil import which
from unittest.mock import patch

from django.conf import settings
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.test import override_settings
from playwright.sync_api import expect, sync_playwright

from panel.models import Connection, Router, User
from panel.notifications import record


@override_settings(SECURE_SSL_REDIRECT=False, SESSION_COOKIE_SECURE=False, CSRF_COOKIE_SECURE=False)
class MotionTests(StaticLiveServerTestCase):
    def setUp(self):
        owner = User.objects.create_user(username="demo")
        record(owner.pk, "info", "Событие панели")
        record(owner.pk, "login", "Вход в роутер", read=True)
        self.client.force_login(owner)
        router = Router.objects.create(name="Дом", owner=owner)
        Connection.objects.create(router=router, method="direct", name="Home",
                                  endpoint="https://router.invalid", status="online")
        Router.objects.create(name="Офис", owner=owner)
        self.cookie = dict(name=settings.SESSION_COOKIE_NAME, value=self.client.session.session_key,
                           url=self.live_server_url)
        driver = self.enterContext(sync_playwright())
        self.browser = driver.chromium.launch(executable_path=which("chromium"))
        self.addCleanup(self.browser.close)
        self.errors = []

    def page(self, width, reduced=False):
        page = self.browser.new_page(viewport={"width": width, "height": 800}, service_workers="block",
                                     reduced_motion="reduce" if reduced else "no-preference")
        page.context.add_cookies([self.cookie])
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        page.set_default_timeout(5000)
        page.add_init_script("""
          window.addEventListener('pagereveal', event => {
            window.hasTransition = !!event.viewTransition;
            event.viewTransition?.ready.then(() => {
              window.timing = Object.fromEntries(document.getAnimations()
                .filter(a => ["arrive", "depart"].includes(a.animationName))
                .map(a => [a.animationName, a.effect.getTiming().duration]));
              window.reverseMotion = document.documentElement.hasAttribute("data-back");
            });
          });
        """)
        page.goto(self.live_server_url + "/")
        return page

    def test_one_click_clears_only_the_open_notification_tab(self):
        page = self.page(390)
        posts = []
        page.on("request", lambda r: posts.append(r.url) if r.method == "POST" else None)
        page.click("[data-bell]")
        clear = page.locator("[data-clear-all]")
        status = page.locator("[data-feed-status]")
        expect(page.locator("[data-feed]")).to_contain_text("Событие панели")
        clear.click()
        expect(status).to_have_text("Событий пока нет")
        expect(clear).to_be_disabled()
        page.click("[data-logins-tab]")
        expect(page.locator("[data-feed]")).to_contain_text("Вход в роутер")
        clear.click()
        expect(status).to_have_text("Входов пока нет")
        expect(clear).to_be_disabled()
        self.assertEqual(posts, [self.live_server_url + "/notifications/",
                                 self.live_server_url + "/notifications/?logins=1"])
        self.assertFalse(self.errors)

    def test_notifications_keep_layout_while_closing(self):
        for width in (390, 1280):
            with self.subTest(width=width):
                page = self.page(width)
                page.click("[data-bell]")
                page.wait_for_function('!document.querySelector("#events").getAnimations().length')
                before, closing = page.locator("#events").evaluate("""box => {
                    const tabs = box.querySelector(".event-tabs");
                    const width = tabs.offsetWidth;
                    box.querySelector("[data-dismiss]").click();
                    return [width, tabs.offsetWidth];
                }""")
                self.assertGreater(before, 0)
                self.assertEqual(before, closing)
                page.wait_for_selector("#events", state="hidden")
                page.click("[data-bell]")
                page.keyboard.press("Escape")
                page.wait_for_selector("#events", state="hidden")
                page.close()
        self.assertFalse(self.errors)

    def test_main_tabs_use_fast_transition(self):
        page = self.page(390)
        for path, reverse in [("/clients/", False), ("/settings/", False), ("/", True)]:
            page.click(f'.mobile-nav a[href="{path}"]')
            page.wait_for_function("window.timing !== undefined")
            self.assertEqual(page.evaluate("window.reverseMotion"), reverse)
            timing = page.evaluate("window.timing")
            self.assertEqual(timing, {"arrive": 205, "depart": 165})
            page.wait_for_function("!document.activeViewTransition")
        self.assertFalse(self.errors)

    @patch("panel.urls.refresh_connection", return_value=None)
    def test_actions_survive_repeated_updates(self, check):
        page = self.page(390)
        page.click('.mobile-nav a[href="/clients/"]')
        page.wait_for_function("window.reverseMotion === false")
        page.evaluate("window.marker = true")
        page.fill("[data-search]", "Дом")
        for _ in range(2):
            self.assertTrue(page.evaluate("refreshContent()"))
            self.assertEqual(page.evaluate("document.activeElement.value"), "Дом")
            self.assertEqual(page.locator("[data-client]:visible").count(), 1)
        page.click("[data-bell]")
        self.assertFalse(page.evaluate("refreshContent()"))
        page.click("#events [data-dismiss]")
        page.click(".client-row form.check button")
        page.wait_for_selector("main > .notice.success")
        check.assert_called_once()
        self.assertTrue(page.evaluate("window.marker"))
        self.assertEqual(page.input_value("[data-search]"), "Дом")
        page.click(".client-row:visible .client-identity")
        page.wait_for_selector("[data-router-card]")
        page.click("[data-open-router-rename-dialog]")
        page.fill("#client-name-input", "Новый дом")
        self.assertFalse(page.evaluate("refreshContent()"))
        self.assertEqual(page.input_value("#client-name-input"), "Новый дом")
        page.keyboard.press("Escape")
        page.click("a.back-link")
        page.wait_for_function("window.reverseMotion === true")
        self.assertFalse(self.errors)

    def test_reduced_motion_keeps_navigation_and_theme(self):
        page = self.page(1440, reduced=True)
        page.click('.side-nav a[href="/settings/"]')
        page.wait_for_selector('[data-page="settings"]')
        self.assertFalse(page.evaluate("window.hasTransition"))
        page.click("#theme-toggle")
        self.assertEqual(page.locator("html").get_attribute("data-theme"), "dark")
        self.assertFalse(page.evaluate("document.getAnimations().length"))
        self.assertFalse(self.errors)
