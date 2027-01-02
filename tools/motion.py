"""Optional Chromium smoke test. Run with Playwright using python manage.py test tools.motion."""
from functools import cached_property
from shutil import which
from time import time
from unittest.mock import patch

from django.conf import settings
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.test import override_settings
from django.utils import timezone
from playwright.sync_api import expect, sync_playwright

from panel import network_summary, traffic
from panel.models import Connection, Router, User, WireGuardLease, WireGuardPeer
from panel.notifications import record
from panel.secrets import encrypt_secret
from panel.test_wireguard import KEY


@override_settings(SECURE_SSL_REDIRECT=False, SESSION_COOKIE_SECURE=False, CSRF_COOKIE_SECURE=False)
class MotionTests(StaticLiveServerTestCase):
    def setUp(self):
        owner = User.objects.create_user(username="demo")
        record(owner.pk, "info", "Событие панели")
        record(owner.pk, "login", "Вход в роутер", read=True)
        self.client.force_login(owner)
        router = Router.objects.create(name="Дом", owner=owner)
        interfaces = [
            {"type": "Wireguard", "name": f"wg{i}", "status_key": "offline" if i == 1 else "online",
             "description": "Очень длинное название сетевого интерфейса" if i == 2 else f"VPN {i}"}
            for i in range(18)  # Keep the compact list tall enough to auto-scroll during a drag.
        ]
        interfaces.extend([
            {"type": "PPPoE", "name": "ISP", "status_key": "online"},
            {"type": "NewType", "name": "New0", "status_key": "unknown"},
        ])
        self.connection = Connection.objects.create(
            router=router, interfaces_data=interfaces, hide_inactive_interfaces=True,
            hidden_interface_groups=["PPPoE", "NewType"], method="direct", name="Home",
            endpoint="https://router.invalid", status="online",
        )
        now = int(time())
        traffic.record(self.connection, {"Wireguard::wg0": [1000, 0], "Wireguard::wg2": [0, 0]}, now - 3600)
        traffic.record(self.connection, {"Wireguard::wg0": [2000, 1000], "Wireguard::wg2": [0, 0]}, now)
        Router.objects.create(name="Офис", owner=owner)
        self.cookie = dict(name=settings.SESSION_COOKIE_NAME, value=self.client.session.session_key,
                           url=self.live_server_url)
        self.errors = []

    @cached_property
    def browser(self):
        # Finish setting up Django fixtures before starting Playwright's event loop.
        driver = self.enterContext(sync_playwright())
        browser = driver.chromium.launch(executable_path=which("chromium"))
        self.addCleanup(browser.close)
        return browser

    def page(self, width, reduced=False, touch=False):
        page = self.browser.new_page(viewport={"width": width, "height": 800}, service_workers="block", has_touch=touch,
                                     reduced_motion="reduce" if reduced else "no-preference")
        page.context.add_cookies([self.cookie])
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        page.set_default_timeout(5000)
        page.add_init_script("""
          window.addEventListener('pagereveal', event => {
            window.hasTransition = !!event.viewTransition;
            // Same-page POST redirects deliberately skip the transition in base.html.
            const from = window.navigation?.activation?.from?.url;
            if (from && new URL(from).pathname === location.pathname) return;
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

    def open_interfaces(self, page):
        connection = self.connection
        page.route("**/interfaces/traffic/", lambda route: route.abort())
        page.goto(f"{self.live_server_url}/routers/{connection.router_id}/?interfaces={connection.pk}#network")
        page.locator(".interface-groups-list").evaluate("el => el.scrollIntoView()")
        page.wait_for_function("!document.activeViewTransition")

    def test_firmware_controls(self):
        offer = dict(firmware="5.1.10", firmware_update_version="5.2.2", firmware_update_available=True,
                     firmware_update_at=timezone.now(), device_model="Viva (KN-1913)")
        Connection.objects.filter(pk=self.connection.pk).update(**offer)
        Router.objects.get(name="Офис").connections.create(
            name="Office", endpoint="https://office.invalid", method="direct", status="online", **offer)
        for width in (320, 390, 1280):
            page = self.page(width, touch=width < 400)
            page.wait_for_function("!document.activeViewTransition")
            page.goto(self.live_server_url + "/clients/")
            page.wait_for_function("!document.activeViewTransition")
            tools = page.locator("[data-firmware-tools]")
            expect(tools).to_be_hidden()
            page.click('[data-filter="updates"]')
            expect(tools).to_be_visible()
            expect(page.locator("form.check").first).to_be_hidden()
            expect(page.locator(".fw-check").first).to_be_visible()
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
            all_routers = page.locator('[data-scope="all"]')
            page.fill("[data-search]", "Дом")
            expect(all_routers).to_be_disabled()
            page.locator(".fw-install:visible").click()
            dialog = page.locator("#firmware-confirm")
            expect(dialog.locator("li")).to_have_count(1)
            expect(dialog).to_contain_text("Дом")
            page.get_by_role("button", name="Отмена").click()
            expect(dialog).to_be_hidden()
            page.fill("[data-search]", "")
            all_routers.click()
            expect(dialog.locator("li")).to_have_count(2)
            if width == 1280:
                dialog.get_by_role("button", name="Установить").click()
                page.wait_for_url("**/clients/?updates=1")
                page.wait_for_function("!document.activeViewTransition")
                expect(tools).to_contain_text("Установка в очереди")
                expect(all_routers).to_be_disabled()
            else:
                page.keyboard.press("Escape")
                page.click('[data-filter="all"]')
                expect(page.locator("form.check").first).to_be_visible()
                expect(page.locator(".fw-install").first).to_be_hidden()
            page.close()
        self.assertEqual(self.errors, [])

    def test_interface_alerts(self):
        c = self.connection
        c.interfaces_data[1].update(rci_id="Wireguard2", description="AWGM WG Server")
        c.save(update_fields=["interfaces_data"])
        for width in (320, 1280):
            page = self.page(width, touch=width == 320, reduced=width == 1280)
            states = {}
            page.route("**/wg/apps/status/", lambda route: route.fulfill(json={"apps": [], "interface_states": states}))
            page.goto(f"{self.live_server_url}/routers/{c.router_id}/?interfaces={c.pk}#network")
            page.wait_for_function("!document.activeViewTransition")
            toggle = page.locator("[data-interface-type-filter-toggle]")
            master = page.locator("[data-all-alerts]")
            count = page.locator("[data-alert-count]")
            first = page.locator('[data-alert-key="wg0"]')
            restored = page.locator('[data-interface-id="Wireguard::wg1"]')
            expect(restored).to_be_hidden()
            expect(restored.locator("small").first).to_have_text("Wireguard2")
            first.click()
            expect(first).to_have_attribute("aria-pressed", "false")
            expect(page.locator('.traffic-row[aria-expanded="true"]')).to_have_count(0)
            toggle.click()
            expect(count).to_have_text("Включено 18 из 19")
            expect(master).to_have_attribute("aria-pressed", "mixed")
            master.click()
            expect(count).to_have_text("Включено 0 из 19")
            expect(page.locator('[data-alert-key="ISP" i]')).to_have_attribute("aria-pressed", "false")
            page.reload()
            expect(first).to_have_attribute("aria-pressed", "false")
            expect(restored).to_be_hidden()
            for stamp, status, visible in [(2, "online", True), (1, "offline", True), (3, "offline", False)]:
                states["wireguard2"] = [status, stamp]
                with page.expect_response("**/wg/apps/status/"):
                    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
                if visible:
                    expect(restored).to_be_visible()
                    expect(restored.locator(".status-led.online")).to_have_count(1)
                else:
                    expect(restored).to_be_hidden()
            toggle.click()
            expect(page.locator("[data-group-count]")).to_have_text("1 из 3")
            master.click()
            expect(count).to_have_text("Включено 19 из 19")
            expect(first).to_have_attribute("aria-pressed", "true")
            self.assertTrue(page.evaluate("document.body.scrollWidth <= innerWidth"))
            page.close()
        self.assertFalse(self.errors)

    def test_compact_interface_list(self):
        page = self.page(320, touch=True)
        page.goto(f"{self.live_server_url}/routers/{self.connection.router_id}/?interfaces={self.connection.pk}#network")
        rows = page.locator(".diagnostic-interface:not([hidden])")
        first, zero = rows.first, rows.nth(1)
        expect(page.locator("[data-traffic-updated]")).to_contain_text("Обновлено")
        expect(first.locator(".traffic-total b")).to_have_text("3 КБ")
        expect(first.locator(".traffic-rx b").first).to_have_text("2 КБ")
        expect(first.locator(".traffic-asof")).to_be_hidden()
        expect(zero.locator(".traffic-total b")).to_have_text("0 Б")
        expect(zero.locator(".traffic-directions")).to_be_hidden()
        expect(rows.nth(2).locator(".traffic-total b")).to_have_text("—")
        first.locator(".traffic-row").click()
        expect(first.locator(".traffic-plot canvas")).to_be_visible()
        expect(first.locator(".traffic-source")).to_contain_text("Обновлено")
        zero.locator(".traffic-row").click()
        expect(first.locator(".traffic-detail")).to_be_hidden()
        expect(zero.locator(".traffic-directions")).to_be_visible()
        self.assertTrue(page.evaluate("document.body.scrollWidth <= innerWidth"))
        toggle = page.locator("[data-interface-type-filter-toggle]")
        toggle.click()
        expect(page.locator("[data-group-count]")).to_have_text("1 из 3")
        expect(page.locator(".interface-category[open] summary")).to_contain_text("Туннели и прокси")
        page.locator('[data-interface-mode="all"]').click()
        expect(rows).to_have_count(18)
        expect(page.locator("[data-interface-order-status]")).to_have_text("Фильтр сохранён")
        expect(page.locator("[data-traffic-updated]")).to_be_hidden()
        switch = page.get_by_role("switch", name="Wireguard")
        page.locator(".interface-switches").get_by_text("Wireguard", exact=True).tap()
        expect(switch).to_be_checked()
        expect(rows).to_have_count(18)
        switch.tap()
        expect(rows).to_have_count(0)
        expect(page.locator("[data-traffic-status]")).to_contain_text("скрыты фильтром")
        expect(page.locator(".interface-category[open] [data-category-count]")).to_have_text("0 из 1")
        page.get_by_role("button", name="Выбрать все").click()
        expect(rows).to_have_count(len(self.connection.interfaces_data))
        expect(page.locator("[data-group-count]")).to_have_text("3 из 3")
        page.get_by_role("button", name="Снять все").click()
        expect(rows).to_have_count(0)
        page.locator(".interface-category summary").filter(has_text="Ethernet и DSL").click()
        page.get_by_role("switch", name="PPPoE").check()
        expect(rows).to_have_count(1)
        expect(rows.first).to_have_attribute("data-interface-type", "PPPoE")
        expect(page.locator("[data-interface-type-filter]")).not_to_have_attribute("aria-busy", "true")
        page.reload()
        expect(rows).to_have_count(1)
        toggle.click()
        expect(page.locator('[data-interface-mode="all"]')).to_have_attribute("aria-pressed", "true")
        expect(page.locator("[data-group-count]")).to_have_text("1 из 3")
        page.locator(".interface-category summary").filter(has_text="Другие").click()
        page.get_by_role("switch", name="NewType").check()
        expect(rows).to_have_count(2)
        page.locator('[data-interface-mode="active"]').click()
        expect(rows).to_have_count(1)
        page.get_by_role("button", name="Выбрать все").click()
        expect(rows).to_have_count(18)
        toggle.click()
        expect(toggle.locator("svg")).to_be_visible()
        expect(page.locator("[data-interface-type-filter]")).to_be_hidden()
        expect(page.locator("[data-traffic-updated]")).to_be_visible()
        self.assertFalse(self.errors)

    @override_settings(WG_ENDPOINT="hub.example.com", WG_PROXY_DOMAIN="apps.example.net",
                       WG_PANEL_HOST="panel.example.com", WG_LAN_SLOTS=2)
    def test_switches_only_respond_on_the_control(self):
        router = Router.objects.create(owner=self.connection.router.owner, name="Test VPN")
        WireGuardLease.objects.create(router=router, ip="10.77.0.2")
        peer = WireGuardPeer.objects.create(router=router, public=KEY, registered=True,
            firewall_enabled=True, checked_at=timezone.now(), handshake=timezone.now())
        router.connections.create(wg_peer=peer, name="Office", method="vpn", status="online",
            endpoint="https://office.example.com:443", username="admin", password="fernet$" + encrypt_secret("test"),
            interfaces_data=[{"name": "Home", "rci_id": "Bridge0", "type": "Bridge", "ipv4": "192.168.3.1"}])
        card = f"{self.live_server_url}/routers/{router.pk}/"
        for width in (390, 1280):
            page = self.page(width, touch=width == 390)
            def activate(locator, **options):
                if width == 390:
                    locator.tap(**options)
                else:
                    locator.click(**options)

            for url, title in [(self.live_server_url + "/settings/", "Мониторинг интерфейсов"),
                               (card + "?edit=client", "Автовход в Keenetic")]:
                page.goto(url)
                page.wait_for_function("!document.activeViewTransition")
                switch = page.get_by_role("switch", name=title)
                expect(switch).to_be_visible()
                row = page.locator("form").filter(has=switch)
                row.evaluate("""form => form.addEventListener('submit', event => {
                    event.preventDefault();
                    form.dataset.submits = Number(form.dataset.submits || 0) + 1;
                })""")
                activate(row.get_by_text(title, exact=True))
                activate(row, position={"x": row.bounding_box()["width"] - 72, "y": 22})
                self.assertIsNone(row.get_attribute("data-submits"))
                self.assertEqual(switch.bounding_box()["height"], 24)
                activate(switch)
                expect(row).to_have_attribute("data-submits", "1")
                switch.press("Space")
                expect(row).to_have_attribute("data-submits", "2")

            for suffix, count in [("", 2), ("?preset=custom", 1)]:
                page.goto(card + "wg/apps/add/" + suffix)
                switches = page.get_by_role("switch", name="Использовать данные роутера")
                expect(switches).to_have_count(count)
                for row in page.locator(".app-password-switch").all():
                    switch = row.get_by_role("switch")
                    activate(row.locator("span"))
                    expect(switch).not_to_be_checked()
                    activate(switch)
                    activate(row.locator("small"))
                    expect(switch).to_be_checked()
                    switch.press("Space")
                    expect(switch).not_to_be_checked()
            page.close()
        self.assertFalse(self.errors)

    def test_device_filters_and_motion(self):
        names = ["iPad", "iPhone", "Lenovo xiaoxin pro14", "roborock-vacuum", "Tanix w2",
                 "8c:35:92:57:fb:d8 - Основная - 2026-11-21 18:50", "TCL c7k",
                 "MacBook Air", "Galaxy A54", "Приставка", "iPhone SE", "Офис"]
        hosts = [dict(name=name, mac=f"02:00:00:ab:cd:{i:02x}", active=i < 5,
                      ip=f"192.168.1.{i+10}" if i < 5 else "0.0.0.0",
                      rssi=-54, band="2.4 GHz" if i == 3 else "5 GHz")
                 for i, name in enumerate(names)]
        now = int(time())
        for i in [2, 3, 4]:
            hosts[i].update(rxbytes=0, txbytes=0)
        network_summary.save_snapshot(self.connection, now-3600, network_summary.normalize(hosts, []))
        for i, count in enumerate([3210000000, 586120, 30880000000], 2):
            hosts[i]["rxbytes"] = count
        network_summary.save_snapshot(self.connection, now, network_summary.normalize(hosts, []))
        for width in (320, 390, 1280):
            page = self.page(width, reduced=width == 1280, touch=width < 400)
            page.goto(f"{self.live_server_url}/routers/{self.connection.router_id}/")
            page.wait_for_function("!document.activeViewTransition")
            devices = page.locator("#net-devices")
            summary = devices.locator("summary").first
            summary.scroll_into_view_if_needed()
            if width == 390:
                # Reverse halfway through opening. Neither tap should jump to the end.
                closed, mid, reverse = devices.evaluate("""el => {
                    const height = el.offsetHeight;
                    const head = el.querySelector("summary");
                    head.click();
                    const motion = el.getAnimations().find(a => a.effect.getKeyframes()[0].maxHeight);
                    motion.currentTime = 100;
                    const mid = el.offsetHeight;
                    head.click();
                    return [height, mid, el.offsetHeight];
                }""")
                self.assertGreater(mid, closed)
                self.assertEqual(reverse, mid)
                expect(devices).to_have_js_property("open", False)
            summary.press("Enter")
            rows = devices.locator("#device-list details:not([hidden])")
            expect(rows).to_have_count(5)
            more = devices.locator(".device-more")
            expect(more).to_have_text("Показать ещё 7")
            more.click()
            expect(rows).to_have_count(12)
            page.wait_for_function("!document.querySelector('#device-list').getAnimations().length")
            self.assertTrue(devices.locator(".net-devices").evaluate(
                "el => el.scrollHeight <= el.clientHeight + 1 && el.scrollWidth <= el.clientWidth + 1"))
            more.click()
            expect(rows).to_have_count(5)
            devices.locator('[data-device-filter="offline"]').click()
            devices.locator(".device-filters .square").click()
            query = devices.get_by_role("searchbox")
            query.fill("ОФИС")
            expect(rows).to_have_count(1)
            expect(rows).to_contain_text("Офис")
            query.fill("02-00-00-AB-CD-0B")
            expect(rows).to_have_count(1)
            query.fill("192.168.1.12")
            expect(devices.locator(".device-empty")).to_be_visible()
            devices.locator('[data-device-filter="online"]').click()
            expect(rows).to_have_count(1)
            rows.locator("summary").click()
            expect(rows.locator(".net-meta .net-line").filter(has_text="Тип устройства")).to_contain_text("Ноутбук")
            expect(rows.locator(".net-meta")).to_contain_text("3,21 ГБ")
            expect(rows.locator(".net-meta")).to_contain_text("-54 дБм")
            self.assertTrue(page.evaluate("refreshContent()"))
            expect(rows).to_have_count(1)
            expect(query).to_have_value("192.168.1.12")
            expect(rows).to_have_js_property("open", True)
            devices.locator(".device-filters .square").click()
            expect(query).to_be_hidden()
            expect(rows).to_have_count(5)
            summary.click()
            expect(devices).to_have_js_property("open", False)
            page.close()
        self.assertFalse(self.errors)

    def test_network_section_motion(self):
        page = self.page(390, touch=True)
        page.goto(f"{self.live_server_url}/routers/{self.connection.router_id}/")
        page.wait_for_function("!document.activeViewTransition")
        network = page.locator("#network")
        network.evaluate("el => el.scrollIntoView()")
        closed = network.bounding_box()
        # Sample the visible edge, since the list is several screens tall.
        sample = """el => {
            const edge = () => Math.min(innerHeight, el.closest('.net-wan').getBoundingClientRect().bottom);
            const values = [edge()];
            el.querySelector('summary').click();
            const motion = el.getAnimations().find(a => a.effect.getKeyframes()[0].maxHeight);
            const duration = motion.effect.getTiming().duration;
            for (const fraction of [0, .25, .5, .75]) {
                motion.currentTime = duration * fraction;
                values.push(edge());
            }
            motion.finish();
            return values;
        }"""
        for opening in (True, False):
            before, start, early, mid, late = network.evaluate(sample)
            self.assertAlmostEqual(before, start, delta=1)
            if opening:
                self.assertTrue(start < early < mid < late < 800)
                expect(network.locator("[data-traffic-updated]")).to_contain_text("Обновлено")
                self.assertGreater(network.bounding_box()["height"], 800)
            else:
                self.assertTrue(start > early > mid > late > closed["y"] + closed["height"])
                self.assertEqual(network.bounding_box(), closed)
        # A second tap should reverse in place, without starting from either end.
        edges = network.evaluate("""el => {
            const summary = el.querySelector('summary');
            summary.click();
            const motion = el.getAnimations().find(a => a.effect.getKeyframes()[0].maxHeight);
            motion.currentTime = 140;
            const before = el.offsetHeight;
            summary.click();
            return [before, el.offsetHeight];
        }""")
        self.assertEqual(*edges)
        page.wait_for_function("!document.querySelector('#network').classList.contains('is-folding')")
        self.assertEqual(network.bounding_box(), closed)
        page.emulate_media(reduced_motion="reduce")
        network.locator("summary").first.press("Enter")
        self.assertGreater(network.bounding_box()["height"], 800)
        self.assertFalse(network.evaluate("el => el.classList.contains('is-folding')"))
        self.assertFalse(self.errors)

    def test_interface_history_motion(self):
        for width, reduced in [(320, False), (390, False), (1280, True)]:
            with self.subTest(width=width):
                page = self.page(width, reduced=reduced, touch=width == 390)
                page.goto(f"{self.live_server_url}/routers/{self.connection.router_id}/?interfaces={self.connection.pk}#network")
                row = page.locator(".diagnostic-interface").first
                button = row.locator(".traffic-row")
                fold = row.locator(".traffic-detail")
                expect(row.locator(".traffic-total b")).to_have_text("3 КБ")
                page.wait_for_function("!document.activeViewTransition")
                # Hold the reply until the opening transition has completely finished.
                pending = []
                page.route("**/interfaces/traffic/", lambda route: pending.append(route))
                button.evaluate("el => el.scrollIntoView({block:'center'})")
                origin = button.bounding_box()
                duration = row.evaluate("""el => {
                    el.querySelector('.traffic-row').click();
                    const fold = el.querySelector('.traffic-detail');
                    const motion = fold.getAnimations().find(a => a.transitionProperty === 'grid-template-rows');
                    return motion?.effect.getTiming().duration || 0;
                }""")
                self.assertEqual(duration, 0 if reduced else 320)
                fold.evaluate("el => Promise.all(el.getAnimations().map(a => a.finished))")
                expect(fold.locator(".traffic-empty")).to_contain_text("Загружаем")
                expect(page.locator("[data-traffic-status]")).to_be_hidden()
                self.assertEqual(button.bounding_box(), origin)
                before = fold.bounding_box()
                self.assertEqual(len(pending), 1)
                route = pending.pop()
                if width == 320:
                    reply = route.fetch()
                    data = reply.json()
                    data["previous"] = [dict(ended_by="boot", updated=data["now"] - 7200,
                                             rx=2000, tx=2000, total=4000)]
                    route.fulfill(json=data)
                else:
                    route.continue_()
                expect(fold.locator("canvas")).to_be_visible()
                expect(fold.locator("[data-period-total]")).to_have_text("Всего 2 КБ")
                self.assertEqual(fold.bounding_box(), before)
                self.assertEqual(button.bounding_box(), origin)
                if width == 320:
                    fold.locator(".traffic-previous summary").click()
                    expect(fold.locator(".traffic-previous strong")).to_contain_text("4 КБ")
                    fold.locator(".traffic-previous summary").click()
                page.unroute("**/interfaces/traffic/")
                button.evaluate("""el => {
                    el.click();
                    const fold = document.getElementById(el.getAttribute('aria-controls'));
                    for (const motion of fold.getAnimations()) motion.currentTime = 120;
                    el.click();
                }""")
                expect(fold.locator("canvas")).to_be_visible()
                button.click()
                expect(fold).to_be_hidden()
                expect(fold.locator("canvas")).to_have_count(0)
                page.close()
        self.assertFalse(self.errors)

    def test_drag_interfaces(self):
        for width in (390, 1280):
            with self.subTest(width=width):
                page = self.page(width, touch=width == 390)
                self.open_interfaces(page)
                rows = page.locator(".diagnostic-interface:not([hidden])")
                first = page.locator('[data-interface-id="Wireguard::wg0"]')
                handle = first.locator("[data-interface-drag-handle]")
                expect(handle).to_be_visible()
                box = handle.bounding_box()
                x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
                distance = rows.nth(1).bounding_box()["height"]
                requests = []
                page.on("request", lambda r: requests.append(r.url) if r.url.endswith("/interfaces/order/") else None)
                if width == 390:
                    session = page.context.new_cdp_session(page)

                    def touch(kind, top=None):
                        session.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints":
                                     [] if top is None else [{"x": x, "y": top}]})

                    touch("touchStart", y)
                    touch("touchMove", y + distance * .8)
                else:
                    page.mouse.move(x, y)
                    page.mouse.down()
                    page.mouse.move(x, y + distance * .8)
                expect(page.locator(".is-dragging")).to_have_attribute("data-interface-id", "Wireguard::wg0")
                expect(rows.nth(1)).to_have_css("transition-property", "transform")
                page.wait_for_function("document.querySelectorAll('.diagnostic-interface:not([hidden])')[1].style.transform")
                self.assertAlmostEqual(handle.bounding_box()["y"], box["y"] + distance * .8, delta=2)
                self.assertEqual(requests, [])
                if width == 390:
                    touch("touchEnd")
                else:
                    page.mouse.up()
                expect(page.locator("[data-interface-order-status]")).to_have_text("Порядок сохранён")
                self.assertEqual(len(requests), 1)
                page.reload()
                expect(rows.nth(1)).to_have_attribute("data-interface-id", "Wireguard::wg0")
                expect(page.locator('[data-interface-id="Wireguard::wg1"][hidden]')).to_have_count(1)
                handle.press("ArrowUp")
                expect(rows.first).to_have_attribute("data-interface-id", "Wireguard::wg0")
                expect(handle).to_be_focused()
                expect(page.locator(".interface-groups-list")).not_to_have_attribute("aria-busy", "true")
                self.assertEqual(len(requests), 2)
                page.close()
        self.assertFalse(self.errors)

    def test_cancel_interface_drag_while_scrolling(self):
        page = self.page(390, reduced=True)
        self.open_interfaces(page)
        rows = page.locator(".diagnostic-interface:not([hidden])")
        handle = rows.first.locator("[data-interface-drag-handle]")
        handle.hover()
        start = page.evaluate("scrollY")
        page.mouse.down()
        page.mouse.move(48, 725)
        page.wait_for_function("start => scrollY > start + 40", arg=start)
        expect(rows.nth(1)).to_have_css("transition-duration", "0s")
        page.keyboard.press("Escape")
        page.mouse.up()
        expect(page.locator(".is-dragging")).to_have_count(0)
        expect(rows.first).to_have_attribute("data-interface-id", "Wireguard::wg0")
        expect(page.locator("[data-interface-order-status]")).to_be_empty()
        self.assertTrue(rows.evaluate_all("rows => rows.every(el => !el.style.transform && !el.getAnimations().length)"))
        self.assertFalse(self.errors)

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
