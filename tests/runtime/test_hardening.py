import base64
import json
import logging
import socket
import subprocess
import sys
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from rich.console import Console

from vibesec.core.context import ScanContext
from vibesec.core.scanner import scan
from vibesec.findings.deduplication import deduplicate_findings
from vibesec.reporting.console import print_summary
from vibesec.runtime.client import RuntimeClient, RuntimePage, report_url, safe_navigation
from vibesec.runtime.cookies import check_cookies
from vibesec.runtime.cors import check_cors
from vibesec.runtime.crawler import crawl
from vibesec.runtime.exposure import check_exposure
from vibesec.runtime.headers import check_headers
from vibesec.runtime.models import finding
from vibesec.runtime.privacy import Identities
from vibesec.runtime.scanner import scan_runtime

TOKEN = "SyntheticPrivateToken987654321"


@pytest.mark.parametrize(
    "segment",
    [
        TOKEN,
        quote(TOKEN, safe=""),
        "%53yntheticPrivateToken987654321",
        "%2553yntheticPrivateToken987654321",
        "short-secret",
    ],
)
def test_public_url_paths_and_queries(segment: str) -> None:
    url = f"https://example.test/download/{segment}?api_key={TOKEN}#private"
    shown = report_url(url)
    assert TOKEN not in shown and segment not in shown
    assert "api_key" not in shown and "private" not in shown
    assert shown == "https://example.test/download/[redacted]?[redacted]"


def test_url_identity_is_not_display_identity() -> None:
    identities = Identities()
    first = finding(
        "rule", f"https://example.test/{TOKEN}?x=one", "t", "c", "d", identities=identities
    )
    second = finding(
        "rule", f"https://example.test/{TOKEN}?x=two", "t", "c", "d", identities=identities
    )
    assert first.url == second.url
    assert first.id != second.id
    assert len(deduplicate_findings([first, first, second])) == 2
    assert TOKEN not in repr(first)
    again = finding(
        "rule", f"https://example.test/{TOKEN}?x=one", "t", "c", "d", identities=identities
    )
    assert first.id == again.id
    other_scan = finding(
        "rule", f"https://example.test/{TOKEN}?x=one", "t", "c", "d", identities=Identities()
    )
    assert other_scan.id != first.id


def test_page_repr_never_includes_private_fields() -> None:
    page = RuntimePage(
        f"https://example.test/{TOKEN}",
        200,
        httpx.Headers({"set-cookie": f"session={TOKEN}"}),
        TOKEN.encode(),
    )
    assert TOKEN not in repr(page)
    assert TOKEN not in page.display_url


def test_transport_debug_is_private(caplog: pytest.LogCaptureFixture) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        logging.getLogger("httpcore.connection").warning("Headers: %s", TOKEN)
        return httpx.Response(200, text="ok", headers={"Set-Cookie": f"session={TOKEN}"})

    with (
        caplog.at_level(logging.DEBUG),
        RuntimeClient(
            f"https://example.test/download/{TOKEN}?token={TOKEN}",
            transport=httpx.MockTransport(handler),
        ) as client,
    ):
        client.request(client.target_url)
    assert TOKEN not in caplog.text
    assert "suppressed" in caplog.text


def test_slow_stream_deadline_preserves_metadata_and_closes() -> None:
    now = [0.0]
    closed = []

    class Slow(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(10):
                now[0] += 3
                yield b"x"

        def close(self) -> None:
            closed.append(True)

    def handler(request: httpx.Request) -> httpx.Response:
        assert all(value <= 5 for value in request.extensions["timeout"].values())
        return httpx.Response(
            200,
            headers={"set-cookie": f"session={TOKEN}", "content-type": "text/html"},
            stream=Slow(),
        )

    with RuntimeClient(
        "https://example.test/",
        transport=httpx.MockTransport(handler),
        clock=lambda: now[0],
        response_deadline=5,
        scan_deadline=5,
    ) as client:
        page = client.request(client.target_url)
        assert page.status_code == 200 and page.body_state == "unavailable"
        assert page.body == b"" and check_cookies(page) and check_headers(page)
        assert TOKEN not in repr(page) + repr(check_cookies(page))
        assert now[0] == 6
        assert client.request(client.target_url) is None
        assert client.requests == 1
        assert client.coverage.failed_requests == 1
        assert client.warnings and closed


def test_body_error_preserves_received_headers() -> None:
    class Broken(httpx.SyncByteStream):
        def __iter__(self):
            yield b"part"
            raise httpx.ReadError(TOKEN)

    with RuntimeClient(
        "https://example.test",
        transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200, headers={"Set-Cookie": f"session={TOKEN}"}, stream=Broken()
            )
        ),
    ) as client:
        page = client.request(client.target_url)
        assert page.body_state == "unavailable"
        assert len(check_cookies(page)) == 3
        assert TOKEN not in repr(client.warnings)


def test_compressed_body_is_skipped() -> None:
    class Unread(httpx.SyncByteStream):
        def __iter__(self):
            raise AssertionError("Compressed data must not be decoded/read")
            yield b""

    with RuntimeClient(
        "https://example.test",
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=Unread())
        ),
    ) as client:
        page = client.request(client.target_url)
        assert page.body_state == "skipped"
        assert client.coverage.skipped_responses == 1
        assert client.warnings


def test_skipped_seed_coverage() -> None:
    context = ScanContext(Path("."), target_url="https://example.test/logout", runtime_enabled=True)
    scan_runtime(
        context, transport=httpx.MockTransport(lambda _: pytest.fail("No request expected"))
    )
    assert context.runtime_coverage.status == "Partial"
    assert context.runtime_coverage.requests_attempted == 0
    assert context.runtime_coverage.checks["exposure"] == "Skipped"
    assert context.runtime_warnings


@pytest.mark.parametrize(
    "url",
    [
        "https://example.test/delete.php",
        "https://example.test/?do=delete",
        "https://example.test/sign-out",
        "https://example.test/?_method=DELETE",
        "https://example.test/%64elete.php",
    ],
)
def test_action_variants(url: str) -> None:
    assert not safe_navigation(url)


def test_redirect_convergence_and_tracking() -> None:
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        if request.url.path in {"/a", "/b"}:
            return httpx.Response(302, headers={"Location": "/final"})
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text=(
                '<a href="/a">a</a><a href="/b">b</a><a href="/items?id=1&utm_source=x">one</a>'
                '<a href="/items?id=1&utm_source=y">duplicate</a><a href="/items?id=2">two</a>'
            )
            if request.url.path == "/"
            else "done",
        )

    with RuntimeClient("https://example.test", transport=httpx.MockTransport(handler)) as client:
        list(crawl(client))
    assert requests.count("https://example.test/final") == 1
    assert sum("/items?" in request for request in requests) == 2


def test_query_limit_reports_partial() -> None:
    html = "".join(f'<a href="/items?id={i}">item</a>' for i in range(10))
    with RuntimeClient(
        "https://example.test",
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, headers={"Content-Type": "text/html"}, text=html)
        ),
    ) as client:
        pages = list(crawl(client, max_query_variants=2))
        client.coverage.finish()
        assert len(pages) == 3
        assert "query-variation" in client.coverage.crawl_limits_reached
        assert client.coverage.status == "Partial"


@pytest.mark.parametrize("name", ["PHPSESSID", "JSESSIONID", "authToken", "connect.sid"])
def test_common_and_partitioned_cookies(name: str) -> None:
    page = RuntimePage(
        "https://example.test",
        200,
        httpx.Headers({"Set-Cookie": f"{name}={TOKEN}; Partitioned; FutureAttribute=yes"}),
    )
    findings = check_cookies(page)
    assert len(findings) == 3
    assert TOKEN not in repr(findings)


@pytest.mark.parametrize(
    "attributes", ["Max-Age=0", "Max-Age=-1", "Expires=Thu, 01 Jan 1970 00:00:00 GMT"]
)
def test_deletion_cookies(attributes: str) -> None:
    page = RuntimePage(
        "https://example.test", 200, httpx.Headers({"Set-Cookie": f"session={TOKEN}; {attributes}"})
    )
    assert check_cookies(page, now=datetime(2026, 1, 1, tzinfo=UTC)) == []


def test_cookie_scopes_and_samesite_none() -> None:
    page = RuntimePage(
        "http://example.test",
        200,
        httpx.Headers(
            [
                ("Set-Cookie", f"session={TOKEN}; HttpOnly; SameSite=None; Path=/one"),
                ("Set-Cookie", f"session={TOKEN}; HttpOnly; SameSite=None; Path=/two"),
            ]
        ),
    )
    findings = check_cookies(page)
    assert len(deduplicate_findings(findings)) == 2
    assert len({f.id for f in findings}) == 2
    assert all("requires Secure" in f.description for f in findings)
    assert TOKEN not in repr(findings)


@pytest.mark.parametrize("hsts", ["max-age=0", "garbage", "max-age=abc", "max-age=-1"])
def test_ineffective_hsts(hsts: str) -> None:
    page = RuntimePage(
        "https://example.test/about",
        200,
        httpx.Headers({"Content-Type": "text/html", "Strict-Transport-Security": hsts}),
    )
    assert any("disabled or invalid" in f.title for f in check_headers(page))


def test_permissive_csp_overrides_xfo_and_policy_dedup() -> None:
    identities = Identities()

    def page(url: str, csp: str) -> RuntimePage:
        return RuntimePage(
            url,
            200,
            httpx.Headers(
                {
                    "Content-Type": "text/html",
                    "Content-Security-Policy": csp,
                    "X-Frame-Options": "DENY",
                }
            ),
            identities=identities,
        )

    weak = [
        f
        for f in check_headers(page("https://example.test/a", "frame-ancestors *"))
        if "Framing" in f.title
    ]
    weak2 = [
        f
        for f in check_headers(page("https://example.test/b", "frame-ancestors *"))
        if "Framing" in f.title
    ]
    strong = [
        f
        for f in check_headers(page("https://example.test/c", "frame-ancestors 'none'"))
        if "Framing" in f.title
    ]
    assert len(deduplicate_findings(weak + weak2)) == 1 and not strong


def jwt(role: str) -> str:
    payload = (
        base64.urlsafe_b64encode(json.dumps({"role": role, "iss": "supabase"}).encode())
        .decode()
        .rstrip("=")
    )
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.syntheticSignature12345"


@pytest.mark.parametrize(
    "body",
    [
        "DATABASE_URL=https://public.example.test",
        "DATABASE_URL=postgres://user@localhost/db",
        "API_KEY=" + jwt("anon"),
        "DATABASE_URL=postgres://user:changeme@localhost/db",
    ],
)
def test_public_environment_values(body: str) -> None:
    assert (
        check_exposure(
            RuntimePage("https://example.test/.env", 200, httpx.Headers(), body.encode()), "/.env"
        )
        == []
    )


def test_service_role_and_multiline_environment() -> None:
    for body in [
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=" + jwt("service_role"),
        'PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\nsyntheticKey\n-----END PRIVATE KEY-----"',
    ]:
        page = RuntimePage("https://example.test/.env", 200, httpx.Headers(), body.encode())
        findings = check_exposure(page, "/.env")
        assert findings
        assert body not in repr(findings)


@pytest.mark.parametrize(
    "reference",
    [
        "ref: refs/heads/../invalid",
        "ref: refs/heads/.hidden",
        "ref: refs/heads/main.lock",
        "ref: refs/heads/a?b",
        "ref: refs/heads/a//b",
    ],
)
def test_invalid_git_reference(reference: str) -> None:
    page = RuntimePage("https://example.test/.git/HEAD", 200, httpx.Headers(), reference.encode())
    assert check_exposure(page, "/.git/HEAD") == []


@pytest.mark.parametrize("length", [40, 64])
def test_detached_git_head(length: int) -> None:
    page = RuntimePage("https://example.test/.git/HEAD", 200, httpx.Headers(), b"a" * length)
    (finding,) = check_exposure(page, "/.git/HEAD")
    assert "not that an entire repository" in finding.description


def test_cors_status_caveat() -> None:
    page = RuntimePage(
        "https://example.test/api/" + TOKEN,
        403,
        httpx.Headers({"Access-Control-Allow-Origin": "*"}),
    )
    (item,) = check_cors(page)
    assert "403" in item.description and "application-wide" in item.description
    assert TOKEN not in repr(item)


def test_privacy_and_all_response_observations(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text('PASSWORD="syntheticStaticPassword987"')
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        if request.url.path.endswith(TOKEN):
            return httpx.Response(
                200, headers={"Content-Type": "text/html"}, text='<a href="/.env">env</a>'
            )
        if request.url.path == "/.env":
            return httpx.Response(
                200,
                headers={
                    "Set-Cookie": f"authToken={TOKEN}; Partitioned",
                    "Access-Control-Allow-Origin": "*",
                },
                text="DATABASE_URL=https://public.example.test",
            )
        return httpx.Response(404)

    context = scan(
        tmp_path,
        f"https://example.test/download/{TOKEN}?key={TOKEN}",
        transport=httpx.MockTransport(handler),
    )
    assert any(TOKEN in request for request in requests)  # original URLs are actually requested
    assert requests.count("https://example.test/.env") == 1
    assert any(f.category == "cookies" for f in context.findings)
    assert any(f.category == "cors" for f in context.findings)
    output = StringIO()
    print_summary(context, Console(file=output, width=160))
    assert TOKEN not in output.getvalue() + repr(context)
    assert context.runtime_coverage.status == "Completed within configured limits"


def test_network_guard_parent_and_child() -> None:
    with pytest.raises(RuntimeError, match="network guard"):
        socket.getaddrinfo("outside.invalid", 443)
    result = subprocess.run(
        [sys.executable, "-c", "import socket; socket.getaddrinfo('outside.invalid', 443)"],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0 and "network guard" in result.stderr


def test_runtime_failure_status_preserves_static(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text('PASSWORD="syntheticStaticPassword987"')

    def offline(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(TOKEN)

    context = scan(tmp_path, "https://example.test/", transport=httpx.MockTransport(offline))
    assert context.runtime_coverage.status == "Failed"
    assert context.runtime_coverage.failed_requests == 1
    assert context.findings and all(item.source == "static" for item in context.findings)
    assert TOKEN not in repr(context)


@pytest.mark.parametrize("limit", ["depth", "page"])
def test_crawl_limit_coverage(limit: str) -> None:
    transport = httpx.MockTransport(
        lambda _: httpx.Response(
            200, headers={"Content-Type": "text/html"}, text='<a href="/next">next</a>'
        )
    )
    with RuntimeClient("https://example.test/", transport=transport) as client:
        list(
            crawl(
                client,
                max_depth=0 if limit == "depth" else 2,
                max_pages=1 if limit == "page" else 50,
            )
        )
        assert limit in client.coverage.crawl_limits_reached
        client.coverage.finish()
        assert client.coverage.status == "Partial"


def test_request_budget_and_policy_differences() -> None:
    with RuntimeClient("https://example.test/", max_requests=0) as client:
        assert client.request(client.target_url) is None
        assert client.warnings and client.coverage.incomplete
    identities = Identities()
    findings = []
    for policy in ("frame-ancestors *", "frame-ancestors invalid:garbage"):
        page = RuntimePage(
            "https://example.test/about",
            200,
            httpx.Headers(
                {
                    "Content-Type": "text/html",
                    "Content-Security-Policy": policy,
                }
            ),
            identities=identities,
        )
        findings.extend(item for item in check_headers(page) if "Framing" in item.title)
    assert len(deduplicate_findings(findings)) == 2


def test_cli_static_and_skipped_private_seed(tmp_path: Path) -> None:
    (tmp_path / "app.py").touch()
    command = [sys.executable, "-m", "vibesec", "scan", str(tmp_path)]
    static = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert static.returncode == 0 and "Runtime: disabled" in static.stdout
    runtime = subprocess.run(
        [*command, "--url", f"http://127.0.0.1/logout/{TOKEN}?key={TOKEN}"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert runtime.returncode == 0 and "Status: Partial" in runtime.stdout
    assert "0 attempted" in runtime.stdout
    assert TOKEN not in runtime.stdout + runtime.stderr


def test_loopback_slow_stream_deadline() -> None:
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Set-Cookie", f"session={TOKEN}")
            self.end_headers()
            try:
                for _ in range(20):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.03)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        start = time.monotonic()
        with RuntimeClient(
            f"http://127.0.0.1:{server.server_port}/",
            timeout=0.15,
            response_deadline=0.1,
            scan_deadline=0.3,
        ) as client:
            page = client.request(client.target_url)
            assert page.status_code == 200
            assert page.body_state == "unavailable"
            assert check_cookies(page)
            assert client.coverage.failed_requests == 1
        assert time.monotonic() - start < 1.5
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
