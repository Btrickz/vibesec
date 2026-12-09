import httpx

from vibesec.findings.deduplication import deduplicate_findings
from vibesec.runtime.client import RuntimePage
from vibesec.runtime.headers import check_headers


def test_missing_headers_deduplicate_by_origin() -> None:
    headers = httpx.Headers({"Content-Type": "text/html"})
    first = check_headers(RuntimePage("https://example.test/", 200, headers))
    second = check_headers(RuntimePage("https://example.test/about", 200, headers))
    assert len(first) == 6
    assert len(deduplicate_findings(first + second)) == 6
    assert all(f.severity.value not in {"critical", "high"} for f in first)


def test_present_headers_and_csp_framing() -> None:
    headers = httpx.Headers(
        {
            "Content-Type": "text/html",
            "Content-Security-Policy": "frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
            "Strict-Transport-Security": "max-age=31536000",
        }
    )
    assert check_headers(RuntimePage("https://example.test/", 200, headers)) == []


def test_no_hsts_on_http_or_headers_on_json() -> None:
    page = RuntimePage("http://example.test/", 200, httpx.Headers({"Content-Type": "text/html"}))
    assert not any("Strict-Transport" in f.title for f in check_headers(page))
    assert (
        check_headers(
            RuntimePage(page.url, 200, httpx.Headers({"Content-Type": "application/json"}))
        )
        == []
    )
