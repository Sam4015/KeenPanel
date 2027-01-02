"""Optional Chromium interaction tests. SSH transport is tested in panel.test_terminal."""
import json
import os
from pathlib import Path

from django.test import override_settings
from django.utils import timezone
from playwright.sync_api import expect

from panel.models import Connection, Router, TerminalProfile, WireGuardLease, WireGuardPeer
from panel.terminal import binding
from panel.test_wireguard import CONFIG, KEY
from tools import motion


@override_settings(**CONFIG, WG_LAN_SLOTS=8, SECURE_SSL_REDIRECT=False, SESSION_COOKIE_SECURE=False, CSRF_COOKIE_SECURE=False)
class TerminalUI(motion.StaticLiveServerTestCase):
    browser = motion.MotionTests.__dict__["browser"]
    page = motion.MotionTests.page

    def capture(self, page, name):
        if folder := os.environ.get("KEEN_TERMINAL_SHOTS"):
            page.screenshot(path=str(Path(folder)/(name+".png")))

    def setUp(self):
        motion.MotionTests.setUp(self)
        owner = Router.objects.get(name="Дом").owner
        now = timezone.now()
        for i, name in enumerate(["Мой роутер", "Витя", "Захар", "Рома"]):
            router = Router.objects.create(owner=owner, name=name)
            WireGuardLease.objects.create(router=router, ip=f"10.77.0.{i+2}")
            peer = WireGuardPeer.objects.create(router=router, registered=True, public=str(i)+KEY[1:],
                                                 handshake=now, checked_at=now)
            if i == 3:
                peer.firewall_enabled = True
                peer.save(update_fields=["firewall_enabled"])
            Connection.objects.create(router=router, wg_peer=peer, method="vpn", interfaces_data=[
                {"rci_id": "Bridge0", "ipv4": "192.168.3.1/24"}])
            if i < 3:
                TerminalProfile.objects.create(peer=peer, binding=binding(peer, "192.168.3.1"), username="root",
                                               port=222, fingerprint="demo", encrypted_password="unused")
        self.html = self.client.get("/terminal/", secure=True, HTTP_HOST=CONFIG["WG_PANEL_HOST"]).content

    def test_mobile_and_desktop(self):
        for width in (390, 320, 1280):
            with self.subTest(width=width):
                page = self.page(width, touch=width < 400)
                page.context.grant_permissions(["clipboard-read", "clipboard-write"])
                page.route("**/terminal/", lambda r: r.fulfill(body=self.html, content_type="text/html"))
                page.route("**/connect/", lambda r: r.fulfill(json={"url": "wss://test.invalid/.keen-terminal",
                                                                    "address": "192.168.3.1", "ticket": "test"}))
                received, sockets = [], []

                def serve(ws):
                    sockets.append(ws)
                    def receive(msg):
                        if isinstance(msg, bytes):
                            received.append(msg)
                        elif "ticket" in json.loads(msg):
                            ws.send(json.dumps(dict(type="host", fingerprint="SHA256:example", trusted=False)))
                        elif "accept" in json.loads(msg):
                            ws.send(json.dumps(dict(type="ready", profile=10)))
                            ws.send("Entware  •  Подключено\r\n\r\n/opt/home/root # ".encode())
                    ws.on_message(receive)

                page.route_web_socket("wss://test.invalid/**", serve)
                page.goto(self.live_server_url+"/terminal/")
                page.wait_for_function("!document.activeViewTransition")
                expect(page.locator(".ssh-row")).to_have_count(4)
                self.capture(page, f"list-{width}")
                page.get_by_role("button", name="Настроить", exact=True).click()
                expect(page.locator("#ssh-edit select")).to_have_count(0)
                expect(page.locator(".ssh-destination")).to_contain_text("Локальный IP · 192.168.3.1")
                expect(page.locator("#ssh-workspace")).not_to_contain_text("10.77.0.")
                name = page.locator(".ssh-destination strong")
                original = name.text_content()
                name.evaluate("(el) => el.textContent = 'ДлинноеИмяРоутера'.repeat(3)")
                self.assertTrue(page.locator("#ssh-edit").evaluate("el => el.scrollWidth <= el.clientWidth"))
                name.evaluate("(el, text) => el.textContent = text", original)
                expect(page.locator("#ssh-save")).not_to_be_checked()
                page.locator("#ssh-save-label").click()
                expect(page.locator("#ssh-save")).not_to_be_checked()
                page.locator("#ssh-save").check()
                page.locator("#ssh-password").fill("demo-password")
                self.capture(page, f"form-{width}")
                page.locator("#ssh-edit .primary").click()
                page.locator("#ssh-confirm .primary").click()
                expect(page.locator("#ssh-status")).to_be_hidden()
                page.locator(".ssh-clients").click()
                page.locator(".ssh-go").first.click()
                page.locator("#ssh-confirm .primary").click()
                expect(page.locator(".ssh-session:visible .status-led.online")).to_have_count(1)
                expect(page.locator("#ssh-tabs .row button")).to_have_count(2)
                page.locator("#ssh-tabs .row button").first.click()
                view = page.locator(".ssh-session:visible")
                grid = view.locator(".xterm-screen")
                box = grid.bounding_box()
                self.capture(page, f"session-{width}")
                if width < 400:
                    dev = page.context.new_cdp_session(page)
                    pt = dict(x=box["x"]+24, y=box["y"]+9)
                    def touch(kind, where=None):
                        dev.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": [where] if where else []})

                    def hold():
                        touch("touchStart", pt)
                        page.wait_for_timeout(600)
                        touch("touchEnd")

                    hold()
                    expect(view.locator(".ssh-grip:visible")).to_have_count(2)
                else:
                    page.mouse.move(box["x"]+1,box["y"]+9)
                    page.mouse.down()
                    page.mouse.move(box["x"]+59,box["y"]+9,steps=6)
                    page.mouse.up()
                expect(view.locator(".ssh-clipboard")).to_be_visible()
                self.capture(page, f"select-{width}")
                if width < 400:
                    view.locator("[data-copy]").click()
                else:
                    page.keyboard.press("Control+Shift+c")
                expect(view.locator(".ssh-clipboard")).to_be_hidden()
                self.assertEqual(page.evaluate("navigator.clipboard.readText()"),"Entware")
                if width < 400:
                    view.locator(".ssh-paste").click()
                else:
                    grid.click()
                    page.keyboard.press("Control+Shift+v")
                page.wait_for_timeout(150)
                self.assertIn(b"Entware",received)
                if width < 400:
                    hold()
                    grip = view.locator(".ssh-grip.end").bounding_box()
                    start = dict(x=grip["x"]+19, y=grip["y"]+9)
                    touch("touchStart", start)
                    for dx in (35, 75, 120):
                        touch("touchMove", dict(x=start["x"]+dx, y=start["y"]))
                        page.wait_for_timeout(60)
                    touch("touchEnd")
                    view.locator("[data-copy]").click()
                    expect(view.locator(".ssh-clipboard")).to_be_hidden()
                    self.assertIn("Подключено", page.evaluate("navigator.clipboard.readText()"))
                    hold()
                    view.locator("[data-select]").click()
                    view.locator("[data-copy]").click()
                    expect(view.locator(".ssh-clipboard")).to_be_hidden()
                    self.assertIn("/opt/home/root", page.evaluate("navigator.clipboard.readText()"))
                else:
                    page.keyboard.press("Control+c")
                    page.wait_for_timeout(100)
                    self.assertIn(b"\x03",received)
                page.evaluate("navigator.clipboard.writeText('one'+String.fromCharCode(10)+'two')")
                view.locator(".ssh-paste").click()
                expect(page.locator("#ssh-confirm")).to_be_visible()
                page.locator("#ssh-confirm .secondary").click()
                expect(page.locator("#ssh-confirm code")).to_be_empty()
                self.assertNotIn(b"one",b"".join(received))
                page.evaluate("Object.defineProperty(navigator, 'clipboard', {value: undefined})")
                view.locator(".ssh-paste").click()
                expect(page.locator("#ssh-text")).to_be_visible()
                page.locator("#ssh-text textarea").fill("manual-test")
                page.locator("#ssh-text .primary").click()
                expect(page.locator("#ssh-text textarea")).to_have_value("")
                page.wait_for_timeout(150)
                self.assertIn(b"manual-test", received)
                self.assertTrue(page.evaluate("document.body.scrollWidth <= innerWidth"))
                view.locator(".ssh-max").click()
                expect(view).to_have_class("ssh-session maximized")
                page.set_viewport_size(dict(width=width, height=380))
                page.wait_for_function("document.querySelector('.maximized .ssh-keys').getBoundingClientRect().bottom <= innerHeight+1")
                view.locator("header .ssh-end").click()
                expect(page.locator(".ssh-session")).to_have_count(1)
                sockets[1].close()
                expect(page.locator(".ssh-session")).to_have_count(0)
                expect(page.locator("#ssh-status")).to_contain_text("Сеанс завершён")
                expect(page.locator("#ssh-list")).to_be_visible()
                page.close()
        self.assertFalse(self.errors)
