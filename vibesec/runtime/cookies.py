"""Observe attributes of likely session cookies, never their values."""

import re
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

from vibesec.findings.models import Finding
from vibesec.runtime.client import RuntimePage
from vibesec.runtime.models import finding

SENSITIVE_COOKIE = re.compile(r"(?:^|[._-])(?:session(?:id)?|sid|auth|token|jwt)(?:$|[._-])", re.I)


def check_cookies(page: RuntimePage) -> list[Finding]:
    return [item for response in [*page.redirects, page] for item in _check_response(response)]


def _check_response(page: RuntimePage) -> list[Finding]:
    findings: list[Finding] = []
    for header in page.headers.get_list("set-cookie"):
        cookie: SimpleCookie[str] = SimpleCookie()
        try:
            cookie.load(header)
        except CookieError:
            continue
        for name, morsel in cookie.items():
            if not SENSITIVE_COOKIE.search(name):
                continue
            missing = []
            if urlsplit(page.url).scheme == "https" and not morsel["secure"]:
                missing.append("Secure")
            if not morsel["httponly"]:
                missing.append("HttpOnly")
            if morsel["samesite"].lower() not in {"lax", "strict", "none"}:
                missing.append("SameSite")
            for attribute in missing:
                findings.append(
                    finding(
                        f"cookie-{attribute.lower()}",
                        page.url,
                        f"Session-like cookie missing {attribute}",
                        "cookies",
                        "The cookie name suggests session/authentication use. Its actual purpose "
                        "and impact are not verified.",
                        evidence=f"Cookie: {name}; {attribute}: missing",
                        identifier=name,
                        remediation=f"Review whether this cookie needs {attribute}.",
                    )
                )
    return findings
