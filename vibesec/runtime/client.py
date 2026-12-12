"""Scoped synchronous HTTP transport with private diagnostics and monotonic deadlines."""

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urldefrag, urlsplit

import httpx

from vibesec import config
from vibesec.runtime.coverage import RuntimeCoverage
from vibesec.runtime.privacy import DEFAULT_IDENTITIES, Identities, private_http_logging, report_url


def normalize_url(value: str) -> str:
    if any(ord(char) < 32 or char.isspace() for char in value) or "\\" in value:
        raise ValueError("Invalid HTTP(S) URL")
    try:
        url = httpx.URL(urldefrag(value)[0])
        if url.scheme not in {"http", "https"} or not url.host or url.userinfo:
            raise ValueError
        return str(url.copy_with(raw_path=url.raw_path))
    except (httpx.InvalidURL, ValueError, UnicodeError):
        raise ValueError("Invalid HTTP(S) URL; embedded credentials are not allowed") from None


def origin(value: str) -> tuple[str, str, int]:
    url = httpx.URL(normalize_url(value))
    port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
    return url.scheme, url.host, port


def safe_navigation(url: str) -> bool:
    """Recognizable actions only; GET side effects cannot be ruled out generally."""
    parsed = urlsplit(url)
    actions = {"logout", "signout", "delete", "remove", "destroy", "unsubscribe", "reset"}
    path = parsed.path
    for _ in range(3):
        path = unquote(path)
    words = set(re.split(r"[/_.;\-]+", path.lower()))
    words.update(re.sub(r"[-_]", "", part.split(".", 1)[0]) for part in path.lower().split("/"))
    query = parse_qs(parsed.query, keep_blank_values=True)
    for key, values in query.items():
        if key.lower() in actions | {"action", "command", "method", "_method"}:
            return False
        if key.lower() in {"do", "op", "operation", "cmd"} and any(
            value.lower() in actions | {"post", "put", "patch"} for value in values
        ):
            return False
    return not words & actions


@dataclass
class RuntimePage:
    url: str = field(repr=False)
    status_code: int
    headers: httpx.Headers = field(repr=False)
    body: bytes = field(default=b"", repr=False)
    truncated: bool = False
    redirects: list["RuntimePage"] = field(default_factory=list, repr=False)
    body_state: str = "available"
    identities: Identities = field(default_factory=lambda: DEFAULT_IDENTITIES, repr=False)
    probe_sent: bool = False

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";", 1)[0].strip().lower()

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def display_url(self) -> str:
        return report_url(self.url)


class DeadlineReached(Exception):
    """No raw URL or transport exception is attached."""


class RuntimeClient:
    def __init__(
        self,
        target_url: str,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = config.HTTP_TIMEOUT,
        user_agent: str = config.USER_AGENT,
        max_bytes: int = config.MAX_RESPONSE_BYTES,
        max_requests: int = config.MAX_RUNTIME_REQUESTS,
        response_deadline: float = config.HTTP_RESPONSE_DEADLINE,
        scan_deadline: float = config.RUNTIME_SCAN_DEADLINE,
        clock: Callable[[], float] = time.monotonic,
        observer: Callable[[RuntimePage], None] | None = None,
    ) -> None:
        self.target_url = normalize_url(target_url)
        self.origin = origin(self.target_url)
        self.max_bytes = max_bytes
        self.max_requests = max_requests
        self.timeout = timeout
        self.response_deadline = response_deadline
        self.clock = clock
        self.ends_at = clock() + scan_deadline
        self.coverage = RuntimeCoverage()
        self.warnings: list[str] = []
        self.identities = Identities()
        self.observer = observer
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": user_agent, "Accept-Encoding": "identity"},
        )

    @property
    def requests(self) -> int:
        return self.coverage.requests_attempted

    def __enter__(self) -> "RuntimeClient":
        return self

    def __exit__(self, *args: object) -> None:
        with private_http_logging():
            self._client.close()
        self._client.cookies.clear()

    def warn(self, message: str, *, incomplete: bool = True) -> None:
        if message not in self.warnings:
            self.warnings.append(message)
        self.coverage.incomplete |= incomplete

    def remaining(self, response_end: float | None = None) -> float:
        remaining = min(self.ends_at, response_end or self.ends_at) - self.clock()
        if remaining <= 0:
            self.warn("A runtime deadline was reached; coverage is incomplete.")
            raise DeadlineReached
        return remaining

    def in_scope(self, url: str) -> bool:
        try:
            return origin(url) == self.origin
        except ValueError:
            return False

    def _observe(self, page: RuntimePage) -> None:
        if self.observer:
            self.observer(page)

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        skip_urls: set[str] | None = None,
    ) -> RuntimePage | None:
        if method not in {"GET", "HEAD"}:
            raise ValueError("Runtime scanning supports GET and HEAD only")
        if not self.in_scope(url):
            self.warn("An out-of-origin or invalid URL was skipped.")
            return None
        current = normalize_url(url)
        visited: set[str] = set()
        history: list[RuntimePage] = []
        for _ in range(config.MAX_REDIRECTS + 1):
            if skip_urls is not None and current in skip_urls:
                return RuntimePage(current, 0, httpx.Headers(), body_state="cached")
            if not safe_navigation(current):
                self.warn("An apparent state-changing action URL was skipped.")
                return None
            if current in visited or self.requests >= self.max_requests:
                self.warn("Redirect loop or runtime request limit reached.")
                return None
            visited.add(current)
            try:
                remaining = self.remaining()
            except DeadlineReached:
                return None
            response_end = self.clock() + min(remaining, self.response_deadline)
            page: RuntimePage | None = None
            self.coverage.requests_attempted += 1
            try:
                self._client.cookies.clear()
                with (
                    private_http_logging(),
                    self._client.stream(
                        method,
                        current,
                        headers=headers,
                        timeout=min(self.timeout, self.remaining(response_end)),
                    ) as response,
                ):
                    page = RuntimePage(
                        current,
                        response.status_code,
                        response.headers,
                        redirects=history.copy(),
                        identities=self.identities,
                        probe_sent=bool(headers and "Origin" in headers),
                    )
                    self.remaining(response_end)
                    if response.status_code in {301, 302, 303, 307, 308}:
                        page.body_state = "not-requested"
                        self.coverage.requests_completed += 1
                        self._observe(page)
                        location = response.headers.get("location")
                        if not location:
                            self.warn("A redirect lacked a destination.")
                            return page
                        candidate = str(httpx.URL(current).join(location))
                        if not self.in_scope(candidate):
                            self.warn("External redirect observed; destination was not requested.")
                            return page
                        history.append(page)
                        current = normalize_url(candidate)
                        continue
                    if method == "HEAD":
                        page.body_state = "not-requested"
                    else:
                        self._read_body(response, page, response_end)
                    self.coverage.requests_completed += 1
                    self._observe(page)
                    return page
            except (DeadlineReached, httpx.HTTPError, httpx.InvalidURL, OSError, ValueError):
                self.coverage.failed_requests += 1
                self.warn("A runtime request was incomplete (network, TLS, protocol, or deadline).")
                if page is not None:
                    page.body = b""
                    page.body_state = "unavailable"
                    self.coverage.skipped_responses += 1
                    self._observe(page)
                return page
            finally:
                self._client.cookies.clear()
        self.warn("Redirect limit reached.")
        return None

    def _read_body(self, response: httpx.Response, page: RuntimePage, response_end: float) -> None:
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            page.body_state = "skipped"
            self.coverage.skipped_responses += 1
            self.warn("Compressed response body skipped; body-dependent coverage is incomplete.")
            return
        chunks = iter([response.content]) if response.is_stream_consumed else response.iter_raw()
        body = bytearray()
        while True:
            self.remaining(response_end)
            # Timeout extensions are updated for transports that consult them per read.
            # httpcore may cache a timeout during a body stream; see documented overshoot.
            timeout = min(self.timeout, self.remaining(response_end))
            response.request.extensions["timeout"] = dict.fromkeys(
                ("connect", "read", "write", "pool"), timeout
            )
            try:
                chunk = next(chunks)
            except StopIteration:
                break
            self.remaining(response_end)
            remaining = self.max_bytes - len(body)
            body.extend(chunk[:remaining])
            if len(chunk) > remaining:
                page.truncated = True
                page.body_state = "truncated"
                self.coverage.skipped_responses += 1
                self.warn("An oversized response body was truncated; coverage is incomplete.")
                break
        page.body = bytes(body)
