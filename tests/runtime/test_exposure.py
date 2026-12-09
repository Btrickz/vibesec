import httpx
import pytest

from vibesec.runtime.client import RuntimePage
from vibesec.runtime.exposure import check_exposure


def test_env_exposure_is_redacted() -> None:
    secret = "realSensitiveCredential987654"
    page = RuntimePage(
        "https://example.test/.env",
        200,
        httpx.Headers({"Content-Type": "text/plain"}),
        f"DB_PASSWORD={secret}\nDEBUG=false".encode(),
    )
    (finding,) = check_exposure(page, "/.env")
    assert finding.severity.value == "high"
    assert secret not in repr(finding)


@pytest.mark.parametrize(
    "status, body, content_type",
    [
        (404, "not found", "text/plain"),
        (200, "<html>API_KEY=realCredential123</html>", "text/html"),
        (200, "Custom error page\nAPI_KEY=realCredential123", "text/plain"),
        (200, "API_KEY=your_api_key_here", "text/plain"),
    ],
)
def test_not_exposure(status: int, body: str, content_type: str) -> None:
    page = RuntimePage(
        "https://example.test/.env",
        status,
        httpx.Headers({"Content-Type": content_type}),
        body.encode(),
    )
    assert check_exposure(page, "/.env") == []


def test_git_head_and_robots() -> None:
    page = RuntimePage(
        "https://example.test/.git/HEAD", 200, httpx.Headers(), b"ref: refs/heads/main\n"
    )
    assert check_exposure(page, "/.git/HEAD")[0].confidence.value == "confirmed"
    page = RuntimePage("https://example.test/robots.txt", 200, httpx.Headers(), b"Disallow: /admin")
    assert check_exposure(page, "/robots.txt") == []


def test_schema_informational() -> None:
    page = RuntimePage(
        "https://example.test/openapi.json", 200, httpx.Headers(), b'{"openapi":"3.0.0","paths":{}}'
    )
    assert check_exposure(page, "/openapi.json")[0].severity.value == "info"
