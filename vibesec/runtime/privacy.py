"""Public URL rendering and opaque identities; never use display URLs for requests."""

import hashlib
import hmac
import logging
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit, urlunsplit

# Only fixed, conventional path words are displayed. Unknown segments are masked,
# even when they do not resemble tokens. This is not universal secret recognition.
PUBLIC_SEGMENTS = frozenset(
    {
        "api",
        "about",
        "status",
        "health",
        "login",
        "download",
        "reset",
        "invite",
        ".env",
        ".git",
        "HEAD",
        "robots.txt",
        "sitemap.xml",
        "openapi.json",
        "swagger.json",
        "[redacted]",
    }
)


def report_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "[redacted URL]"
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        authority = host + (f":{parsed.port}" if parsed.port is not None else "")
        segments = []
        for segment in parsed.path.split("/"):
            decoded = segment
            for _ in range(3):
                decoded = unquote(decoded)
            segments.append(decoded if decoded in PUBLIC_SEGMENTS or not decoded else "[redacted]")
        return urlunsplit(
            (
                parsed.scheme,
                authority,
                "/".join(segments) or "/",
                "[redacted]" if parsed.query else "",
                "",
            )
        )
    except (ValueError, UnicodeError):
        return "[redacted URL]"


@dataclass
class Identities:
    """Keyed identities are stable within a scan, deliberately not across scans."""

    _key: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)

    def fingerprint(self, *parts: str) -> str:
        encoded = repr(parts).encode("utf-8", errors="replace")
        return hmac.new(self._key, encoded, hashlib.sha256).hexdigest()


# Standalone check functions share identities for their process lifetime.
# Real scans always provide a fresh Identities instance through RuntimePage.
DEFAULT_IDENTITIES = Identities()
_private_http = ContextVar("vibesec_private_http", default=False)


@contextmanager
def private_http_logging() -> Iterator[None]:
    """Sanitize dependency diagnostics on this execution context, including errors."""
    previous = logging.getLogRecordFactory()

    def factory(*args: object, **kwargs: object) -> logging.LogRecord:
        record = previous(*args, **kwargs)
        if _private_http.get() and (
            record.name in {"httpx", "httpcore"} or record.name.startswith(("httpx.", "httpcore."))
        ):
            record.msg = "VibeSec HTTP diagnostic: sensitive details suppressed"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return record

    token = _private_http.set(True)
    logging.setLogRecordFactory(factory)
    try:
        yield
    finally:
        _private_http.reset(token)
        logging.setLogRecordFactory(previous)
