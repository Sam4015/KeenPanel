"""Initial access to a new installation. Never accept a public default password alone."""
import re

from django.contrib.auth.forms import AuthenticationForm
from django.core.signing import Signer


def setup_key():
    # Reproducible on this VPS after a DNS retry. No plaintext token file.
    return Signer(salt="keenpanel.install.first-login").signature("admin")


def initial_password(key):
    return "admin:" + key


class PanelLoginForm(AuthenticationForm):
    def clean_password(self):
        password = self.cleaned_data["password"]
        key = self.data.get("setup_key", "")
        self.initial_login = (self.cleaned_data.get("username") == "admin" and password == "admin"
                              and re.fullmatch(r"[a-zA-Z0-9_-]{43}", key) is not None)
        return initial_password(key) if self.initial_login else password

    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        if self.initial_login:
            if not (user.is_superuser and user.must_change_password):
                raise self.get_invalid_login_error()
            self.request.session["initial_admin"] = user.pk
