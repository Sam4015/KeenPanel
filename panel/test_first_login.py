from io import StringIO

from django.contrib.auth import authenticate
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings

from .models import User


@override_settings(ALLOWED_HOSTS=["panel.example.test", "testserver"])
class FirstLoginTests(TestCase):
    def banner(self):
        out = StringIO()
        call_command("first_login", stdout=out)
        return out.getvalue()

    def setUp(self):
        call_command("first_login", "--create")
        banner = self.banner()
        self.assertIn("https://panel.example.test/login/#setup=", banner)
        self.key = banner.split("#setup=")[1].splitlines()[0]
        self.assertEqual(len(self.key), 43)
        self.credentials = dict(username="admin", password="admin", setup_key=self.key)

    def test_requires_both_link_and_credentials(self):
        self.assertIsNone(authenticate(username="admin", password="admin"))
        for changes in ({"setup_key": ""}, {"setup_key": "X"*43}, {"password": "other"}, {"username": "other"}):
            result = self.client.post("/login/", {**self.credentials, **changes}, secure=True)
            self.assertEqual(result.status_code, 200)
            self.assertNotContains(result, self.key)
            self.assertNotIn("_auth_user_id", self.client.session)

    def test_forced_change_retires_link_and_preserves_normal_login(self):
        self.assertIn(self.key, self.banner())
        response = self.client.post("/login/", self.credentials, secure=True)
        self.assertEqual(response.status_code, 302)
        self.assertRedirects(self.client.get("/clients/", secure=True), "/password/", fetch_redirect_response=False)
        self.assertNotContains(self.client.get("/password/", secure=True), 'name="old_password"')
        for password in ("admin", "Private-Test-Value-5834!"):
            response = self.client.post("/password/", dict(new_password1=password, new_password2=password), secure=True)
            self.assertEqual(response.status_code, 200 if password == "admin" else 302)
        self.assertEqual(self.client.get("/", secure=True).status_code, 200)
        self.assertContains(self.client.get("/password/", secure=True), 'name="old_password"')
        self.client.logout()
        with self.assertRaises(CommandError):
            call_command("first_login", "--create")
        self.assertNotIn("#setup=", self.banner())
        self.assertEqual(self.client.post("/login/", self.credentials, secure=True).status_code, 200)
        self.assertTrue(self.client.login(username="admin", password=password))

    def test_existing_temporary_password_unchanged(self):
        admin = User.objects.get(username="admin")
        admin.set_password("Existing-temporary-key-2027")
        admin.save()
        self.assertNotIn("#setup=", self.banner())
        self.assertEqual(self.client.post("/login/", self.credentials, secure=True).status_code, 200)
        self.assertTrue(self.client.login(username="admin", password="Existing-temporary-key-2027"))
        self.assertContains(self.client.get("/password/", secure=True), 'name="old_password"')
