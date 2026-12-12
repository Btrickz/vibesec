from io import StringIO
from pathlib import Path

import httpx
from rich.console import Console

from vibesec.core.scanner import scan
from vibesec.reporting.console import print_summary


def test_static_and_runtime(tmp_path: Path) -> None:
    secret = "realSensitivePassword98765"
    cookie = "hiddenCookieValue987654"
    (tmp_path / ".env").write_text(f"DB_PASSWORD={secret}")
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.host == "example.test"
        assert request.method == "GET"
        assert "Cookie" not in request.headers
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html", "Set-Cookie": f"sid={cookie}"},
                text='<a href="https://external.test/">out</a><a href="/redirect">redirect</a>',
            )
        if request.url.path == "/redirect":
            return httpx.Response(302, headers={"Location": "https://external.test/"})
        if request.url.path == "/.env":
            return httpx.Response(200, text=f"DB_PASSWORD={secret}")
        return httpx.Response(404)

    context = scan(tmp_path, "https://example.test/", transport=httpx.MockTransport(handler))
    assert {f.source for f in context.findings} == {"static", "runtime"}
    output = StringIO()
    print_summary(context, Console(file=output, width=150))
    assert secret not in output.getvalue()
    assert cookie not in output.getvalue()
    assert "Runtime: enabled" in output.getvalue()
    assert len(requests) <= 10


def test_offline_preserves_static(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("DB_PASSWORD=realSensitivePassword98765")

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("private diagnostic")

    from dataclasses import replace

    static_map = tmp_path / "static.json"
    live_map = tmp_path / "live.json"
    static = scan(tmp_path, location_map=static_map)
    context = scan(
        tmp_path,
        "https://example.test",
        transport=httpx.MockTransport(handler),
        location_map=live_map,
    )

    def resolved_findings(findings, location_map):
        import json

        paths = json.loads(location_map.read_text())["files"]
        return [replace(item, id="", file=Path(paths[item.file.as_posix()])) for item in findings]

    assert resolved_findings(static.findings, static_map) == resolved_findings(
        context.findings, live_map
    )
    assert context.runtime_warnings
    assert "private diagnostic" not in repr(context.runtime_warnings)
