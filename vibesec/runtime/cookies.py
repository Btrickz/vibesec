"""Tolerant Set-Cookie attribute inspection without retaining or reporting values."""

import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from vibesec.findings.models import Finding
from vibesec.runtime.client import RuntimePage
from vibesec.runtime.models import finding

SENSITIVE_COOKIE = re.compile(r"(?:^|[._-])(?:session(?:id)?|sid|auth|token|jwt)(?:$|[._-])", re.I)


def _session_name(name: str) -> bool:
    split = re.sub(r"([a-z])([A-Z])", r"\1-\2", name)
    return name.lower() in {"phpsessid", "jsessionid"} or bool(SENSITIVE_COOKIE.search(split))


def _deleted(attributes: dict[str, str], now: datetime) -> bool:
    if "max-age" in attributes:
        try:
            return int(attributes["max-age"]) <= 0
        except ValueError:
            pass
    try:
        expires = parsedate_to_datetime(attributes.get("expires", ""))
        return expires.replace(tzinfo=expires.tzinfo or UTC) <= now
    except (ValueError, TypeError, OverflowError):
        return False


def check_cookies(page: RuntimePage, *, now: datetime | None = None) -> list[Finding]:
    current = now or datetime.now(UTC)
    return [
        item for response in [*page.redirects, page] for item in _check_response(response, current)
    ]


def _check_response(page: RuntimePage, now: datetime) -> list[Finding]:
    findings: list[Finding] = []
    for header in page.headers.get_list("set-cookie"):
        parts = header.split(";")
        name, separator, _ = parts[0].partition("=")
        name = name.strip()
        if (
            not separator
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name)
            or not _session_name(name)
        ):
            continue
        attributes: dict[str, str] = {}
        for part in parts[1:]:
            key, _, value = part.strip().partition("=")
            attributes[key.lower()] = value.strip().strip('"')
        if _deleted(attributes, now):
            continue
        parsed = urlsplit(page.url)
        domain = attributes.get("domain", parsed.hostname or "").lower().lstrip(".")
        default_path = parsed.path.rsplit("/", 1)[0] or "/"
        path = attributes.get("path", default_path)
        if not path.startswith("/"):
            path = default_path
        scope = repr((name, domain, path, "domain" in attributes))
        # Long/custom cookie names may themselves embed sensitive identifiers.
        label = (
            name
            if name.lower()
            in {
                "session",
                "sessionid",
                "sid",
                "auth",
                "token",
                "jwt",
                "connect.sid",
                "phpsessid",
                "jsessionid",
                "authtoken",
                "__host-session",
                "__secure-session",
            }
            else "session-like [redacted name]"
        )
        checks: list[tuple[str, str]] = []
        if parsed.scheme == "https" and "secure" not in attributes:
            checks.append(("Secure", "Secure is missing on an HTTPS response."))
        if "httponly" not in attributes:
            checks.append(
                ("HttpOnly", "Review whether client-side scripts need access to this cookie.")
            )
        same_site = attributes.get("samesite", "").lower()
        if same_site not in {"lax", "strict", "none"}:
            checks.append(
                (
                    "SameSite",
                    "SameSite is missing or invalid. Modern browsers may default "
                    "to Lax; absence alone does not prove cross-site request exposure.",
                )
            )
        elif same_site == "none" and "secure" not in attributes:
            checks.append(
                (
                    "SameSite-None-Secure",
                    "SameSite=None requires Secure in modern browsers; "
                    "this combination may be rejected rather than sent cross-site.",
                )
            )
        for attribute, caveat in checks:
            findings.append(
                finding(
                    f"cookie-{attribute.lower()}",
                    page.url,
                    f"Session-like cookie missing {attribute}",
                    "cookies",
                    "The name suggests authentication/session use; purpose is unverified. "
                    + caveat,
                    evidence=f"Cookie: {label}; {attribute}: missing or invalid",
                    identifier=scope,
                    identities=page.identities,
                    remediation=f"Review whether this cookie needs {attribute}.",
                )
            )
    return findings
