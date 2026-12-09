"""Same-origin HTTP transport with bounded bodies and manually checked redirects."""

from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urldefrag, urlsplit, urlunsplit

import httpx

from vibesec import config


def normalize_url(value: str) -> str:
    if any(ord(char) < 32 or char.isspace() for char in value) or "\\" in value:
        raise ValueError("URL must not contain whitespace, control characters, or backslashes")
    try:
        url = httpx.URL(urldefrag(value)[0])
        if url.scheme not in {"http", "https"} or not url.host or url.userinfo:
            raise ValueError("Only absolute HTTP(S) URLs without credentials are supported")
        return str(url.copy_with(raw_path=url.raw_path))
    except (httpx.InvalidURL, ValueError) as exc:
        raise ValueError(
            "Invalid HTTP(S) target URL; embedded credentials are not allowed"
        ) from exc


def origin(value: str) -> tuple[str, str, int]:
    url = httpx.URL(normalize_url(value))
    port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
    return url.scheme, url.host, port


def safe_navigation(url: str) -> bool:
    """Skip obvious action links, including redirect destinations; not a safety guarantee."""
    parsed = urlsplit(url)
    actions = {"logout", "signout", "delete", "remove", "destroy", "unsubscribe", "reset"}
    segments = set(unquote(parsed.path).lower().replace("-", "/").split("/"))
    query = {key.lower() for key in parse_qs(parsed.query, keep_blank_values=True)}
    return not (segments & actions or query & (actions | {"action", "command", "method"}))


def report_url(value: str) -> str:
    """Never put query parameter values or fragments in a report."""
    parsed = urlsplit(value)
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, "[redacted]" if parsed.query else "", "")
    )


@dataclass
class RuntimePage:
    url: str
    status_code: int
    headers: httpx.Headers
    body: bytes = b""
    truncated: bool = False
    redirects: list["RuntimePage"] = field(default_factory=list, repr=False)

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";", 1)[0].strip().lower()

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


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
    ) -> None:
        self.target_url = normalize_url(target_url)
        self.origin = origin(self.target_url)
        self.max_bytes = max_bytes
        self.max_requests = max_requests
        self.requests = 0
        self.warnings: list[str] = []
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": user_agent, "Accept-Encoding": "identity"},
        )

    def __enter__(self) -> "RuntimeClient":
        return self

    def __exit__(self, *args: object) -> None:
        self._client.close()

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def in_scope(self, url: str) -> bool:
        try:
            return origin(url) == self.origin
        except ValueError:
            return False

    def request(
        self, url: str, *, method: str = "GET", headers: dict[str, str] | None = None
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
            if not safe_navigation(current):
                self.warn("An apparent state-changing action URL was skipped.")
                return None
            if current in visited or self.requests >= self.max_requests:
                self.warn("Redirect loop or runtime request limit reached.")
                return None
            visited.add(current)
            self.requests += 1
            try:
                # Observe cookies without replaying them as authentication/session state.
                self._client.cookies.clear()
                with self._client.stream(method, current, headers=headers) as response:
                    page = RuntimePage(current, response.status_code, response.headers)
                    page.redirects = history.copy()
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not location:
                            return page
                        candidate = str(httpx.URL(current).join(location))
                        if not self.in_scope(candidate):
                            self.warn("External redirect observed; destination was not requested.")
                            return page
                        current = normalize_url(candidate)
                        history.append(page)
                        continue
                    if method != "HEAD":
                        self._read_body(response, page)
                    return page
            except (httpx.HTTPError, OSError, ValueError):
                # Exception text can contain credentials, query strings or server data.
                self.warn("A runtime request failed (connection, timeout, TLS, or protocol error).")
                return None
        self.warn("Redirect limit reached.")
        return None

    def _read_body(self, response: httpx.Response, page: RuntimePage) -> None:
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            self.warn("Compressed response body skipped to preserve the response-size bound.")
            return
        chunks = [response.content] if response.is_stream_consumed else response.iter_raw()
        body = bytearray()
        for chunk in chunks:
            remaining = self.max_bytes - len(body)
            body.extend(chunk[:remaining])
            if len(chunk) > remaining:
                page.truncated = True
                self.warn("An oversized response body was truncated.")
                break
        page.body = bytes(body)
