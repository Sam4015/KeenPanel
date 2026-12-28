"""One interactive login to an explicitly selected local app. No credential probing."""
import re
from html.parser import HTMLParser

from yarl import URL

from .wg_auth import LoginError, update_cookies, upstream_headers

_LIMIT = 128 * 1024
_LOGIN = re.compile(r"(?:login|log-in|sign-in|signin|auth|authenticate|session|sessions)(?:\.(?:php|html?|cgi))?", re.I)


def local_login_url(base, address):
    """Accept only the local root or a login endpoint on the very same origin."""
    if "\\" in address or address.startswith("//") or any(ord(c) < 32 for c in address):
        return None
    try:
        dest = base.join(URL(address))
        if (dest.user is not None or dest.password is not None or dest.origin() != base.origin()
                or dest.fragment or dest.query_string):
            return None
        if dest.path == "/" or _LOGIN.fullmatch(dest.path.rstrip("/").rsplit("/", 1)[-1]):
            return dest
    except (ValueError, UnicodeError):
        pass
    return None


_UNSUPPORTED = re.compile(r"captcha|one-time-code|new-password|register|sign-?up|reset-password|forgot-password|\botp\b", re.I)


class LoginForm(HTMLParser):
    """Ambiguous, multi-step, registration and script-driven pages stay manual."""
    def __init__(self):
        super().__init__()
        self.forms = []
        self.current = None
        self.unsupported = False

    def handle_starttag(self, tag, raw):
        attrs = {key: value or "" for key, value in raw}
        if (tag in ("base", "iframe", "template") or len(attrs) != len(raw)
                or {"formaction", "form", "formmethod", "data-sitekey", "formenctype"} & attrs.keys()
                or any(_UNSUPPORTED.search(attrs.get(k, "")) for k in ("id", "name", "class", "src", "autocomplete", "action"))):
            self.unsupported = True
        if tag == "form":
            if self.current is not None:
                self.unsupported = True
            self.current = []
            self.forms.append((attrs, self.current))
        elif tag == "input" and self.current is not None:
            self.current.append(attrs)
        elif self.current is not None and tag in ("textarea", "select"):
            self.unsupported = True

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None

    def fields(self, base, username, password):
        if self.unsupported or len(self.forms) != 1 or self.current is not None:
            return None
        form, inputs = self.forms[0]
        if (form.get("method", "").lower() != "post" or "onsubmit" in form
                or form.get("enctype", "application/x-www-form-urlencoded").lower()
                != "application/x-www-form-urlencoded"):
            return None
        action = local_login_url(base, form.get("action", ""))
        if action is None:
            return None
        values = {}
        user = secret = False
        for field in inputs:
            kind = field.get("type", "text").lower()
            name = field.get("name", "")
            if kind in ("submit", "button", "reset"):
                continue
            if not name or name in values or "disabled" in field or "readonly" in field:
                return None
            if kind == "hidden":
                if name.lower() in ("_method", "action", "operation"):
                    return None
                values[name] = field.get("value", "")
            elif kind in ("text", "email") and not user and name.lower() in ("user", "username", "login", "email"):
                values[name], user = username, True
            elif kind == "password" and not secret and name.lower() in ("password", "pass", "passwd", "pwd"):
                values[name], secret = password, True
            elif kind != "checkbox" or "required" in field:
                return None
        return (action, values) if user and secret else None


async def web_login(client, route, response):
    """First inspect a public challenge. Never follow a credential-bearing redirect."""
    url = URL(route.upstream + "/")
    headers = {"Accept": "text/html", "Accept-Encoding": "identity"}
    options = dict(allow_redirects=False, timeout=8, headers=headers)
    cookies = {}
    for _ in range(3):
        upstream_headers(route.mode, cookies, headers)
        async with client.get(url, **options) as page:
            if page.status == 401:
                basic = any(value.lower().startswith("basic ") for value in page.headers.getall("WWW-Authenticate", []))
                return "basic" if basic and ":" not in route.auth[0] else "manual"
            update_cookies(page, cookies, response, route.mode)
            if page.status in (301, 302, 303, 307, 308):
                location = page.headers.get("Location")
                url = local_login_url(url, location) if location else None
                if not url:
                    return "manual"
                continue
            if page.status != 200 or page.content_type != "text/html" or page.headers.get("Content-Encoding"):
                return "manual"
            body = bytearray()
            async for chunk in page.content.iter_chunked(8192):
                body.extend(chunk)
                if len(body) > _LIMIT:
                    return "manual"
            form = LoginForm()
            try:
                form.feed(body.decode("utf-8"))
                form.close()
            except (ValueError, AssertionError):
                return "manual"
            fields = form.fields(url, *route.auth)
            if not fields:
                return "manual"
            break
    else:
        return "manual"

    action, data = fields
    headers.update(Origin=str(url.origin()), Referer=str(url))
    upstream_headers(route.mode, cookies, headers)
    async with client.post(action, data=data, **options) as result:
        if result.status not in (200, 204, 301, 302, 303):
            return "manual"
        update_cookies(result, cookies, response, route.mode)
        return cookies or "manual"
