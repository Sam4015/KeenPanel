from django.test import Client, TestCase

from .models import PanelEvent, User
from .notifications import record


class EventTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username="a")
        self.other = User.objects.create_user(username="b")
        self.client.force_login(self.owner)

    def test_owner_scoping_read_clear_and_concurrent_arrivals(self):
        old = record(self.owner.pk, "info", "one")
        newer = record(self.owner.pk, "warning", "two")
        record(self.other.pk, "warning", "private")
        feed = self.client.get("/notifications/", secure=True)
        self.assertIn("no-store", feed["Cache-Control"])
        self.assertEqual(feed.json()["unread"], 2)
        self.assertNotContains(feed, "private")
        self.assertContains(self.client.get("/clients/", secure=True), "data-bell")
        for action, last, expected in (("read", newer.pk, 1), ("read_all", newer.pk, 0)):
            self.assertEqual(self.client.post("/notifications/", {"action":action,"last":last},
                                              secure=True).json()["unread"], expected)
        record(self.owner.pk, "info", "late")
        result = self.client.post("/notifications/", {"action":"clear_all","last":newer.pk}, secure=True)
        self.assertEqual([x["text"] for x in result.json()["items"]], ["late"])
        self.assertTrue(PanelEvent.objects.filter(owner=self.other).exists())
        self.assertFalse(PanelEvent.objects.filter(pk=old.pk).exists())

    def test_notification_dialog_and_existing_setup_notice(self):
        message = "Настраиваем Syslog для текущих и новых клиентов."
        event = record(self.owner.pk, "success", message)
        page = self.client.get("/clients/", secure=True)
        self.assertContains(page, 'id="events" closedby="any"')
        data = self.client.get("/notifications/", secure=True).json()
        self.assertEqual(data["unread"], 1)
        self.assertEqual(data["items"][0]["text"],
                         "Настраиваем мониторинг интерфейсов для текущих и новых клиентов.")
        event.refresh_from_db()
        self.assertEqual(event.text, message)
        self.assertFalse(event.read)

    def test_auth_csrf_pagination_and_retention(self):
        client = Client(enforce_csrf_checks=True)
        self.assertEqual(client.get("/notifications/", secure=True).status_code, 302)
        client.force_login(self.owner)
        self.assertEqual(client.post("/notifications/", {"action":"clear_all","last":9}, secure=True).status_code, 403)
        self.assertEqual(self.client.post("/notifications/", {"action":"clear_all"}, secure=True).status_code, 400)
        for n in range(202):
            record(self.owner.pk, "info", str(n))
        data = self.client.get("/notifications/", secure=True).json()
        self.assertEqual((data["unread"], len(data["items"]), data["more"]), (200, 25, True))
        next_page = self.client.get("/notifications/", {"before":data["items"][-1]["id"]}, secure=True).json()
        self.assertEqual(next_page["items"][0]["text"], "176")

    def test_login_log_is_separate_and_never_raises_the_badge(self):
        record(self.owner.pk, "success", "done")
        last = record(self.owner.pk, "login", "sample", read=True)
        page = self.client.get("/notifications/?logins=1", secure=True).json()
        self.assertEqual((page["unread"],len(page["items"])), (1,1))
        self.assertEqual(page["items"][0]["text"], "sample")
        self.client.post("/notifications/?logins=1", {"action":"clear_all", "last":last.pk}, secure=True)
        self.assertEqual(self.client.get("/notifications/?count=1", secure=True).json(), {"unread":1})
        self.assertFalse(PanelEvent.objects.filter(pk=last.pk).exists())
