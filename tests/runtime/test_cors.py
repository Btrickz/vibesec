import httpx
import pytest

from vibesec.runtime.client import RuntimePage
from vibesec.runtime.cors import PROBE_ORIGIN, check_cors


@pytest.mark.parametrize(
    "allowed, credentials, expected",
    [
        (None, False, None),
        ("https://trusted.test", True, None),
        ("*", False, "info"),
        ("*", True, "info"),
        (PROBE_ORIGIN, False, "low"),
        (PROBE_ORIGIN, True, "medium"),
    ],
)
def test_cors(allowed: str | None, credentials: bool, expected: str | None) -> None:
    headers = httpx.Headers()
    if allowed:
        headers["Access-Control-Allow-Origin"] = allowed
    if credentials:
        headers["Access-Control-Allow-Credentials"] = "true"
    findings = check_cors(RuntimePage("https://example.test/", 200, headers), probe_sent=True)
    if expected is None:
        assert findings == []
    else:
        assert findings[0].severity.value == expected
        if allowed == "*" and credentials:
            assert "Browsers reject" in findings[0].description
