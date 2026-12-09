import httpx

from vibesec.runtime.client import RuntimePage
from vibesec.runtime.cookies import check_cookies


def test_session_attributes_and_redaction() -> None:
    secret = "privateSessionCredential987654"
    page = RuntimePage(
        "https://example.test/", 200, httpx.Headers({"Set-Cookie": f"session={secret}"})
    )
    findings = check_cookies(page)
    assert len(findings) == 3
    assert secret not in repr(findings)
    assert all("session" in f.evidence for f in findings)


def test_secure_session_and_ordinary_cookie() -> None:
    page = RuntimePage(
        "https://example.test/",
        200,
        httpx.Headers(
            [
                ("Set-Cookie", "sid=hidden; Secure; HttpOnly; SameSite=Lax"),
                ("Set-Cookie", "theme=dark"),
            ]
        ),
    )
    assert check_cookies(page) == []


def test_http_cookie_does_not_claim_secure_missing() -> None:
    page = RuntimePage(
        "http://example.test/", 200, httpx.Headers({"Set-Cookie": "connect.sid=hidden"})
    )
    assert len(check_cookies(page)) == 2


def test_redirect_cookie_is_checked() -> None:
    first = RuntimePage(
        "https://example.test/", 302, httpx.Headers({"Set-Cookie": "session=privateValue"})
    )
    final = RuntimePage("https://example.test/final", 200, httpx.Headers(), redirects=[first])
    findings = check_cookies(final)
    assert len(findings) == 3
    assert "privateValue" not in repr(findings)
