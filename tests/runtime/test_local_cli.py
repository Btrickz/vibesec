"""Exercise both installed entry points against an owned loopback fixture."""

import os
import subprocess
import sys
import sysconfig
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest


def installed_command() -> Path:
    scripts = Path(sysconfig.get_path("scripts"))
    return scripts / ("vibesec.exe" if os.name == "nt" else "vibesec")


def test_installed_command_uses_scripts_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python.exe"))
    scripts = tmp_path / "Scripts"
    monkeypatch.setattr(sysconfig, "get_path", lambda name: {"scripts": str(scripts)}[name])
    assert installed_command().parent == scripts


@pytest.mark.parametrize("entrypoint", ["module", "command"])
def test_local_runtime_cli(tmp_path: Path, entrypoint: str) -> None:
    secret = "localSyntheticPassword987654"
    cookie = "localSyntheticCookie123456"
    requests: list[str] = []
    (tmp_path / "app.py").write_text(f'PASSWORD="{secret}"')

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            requests.append(self.path)
            bodies = {
                "/": '<a href="/about#top">about</a><a href="https://outside.invalid">out</a>',
                "/about": "<p>Local fixture</p>",
                "/.env": f"DB_PASSWORD={secret}",
                "/.git/HEAD": "ref: refs/heads/main\n",
            }
            self.send_response(200 if self.path in bodies else 404)
            self.send_header(
                "Content-Type", "text/html" if self.path in {"/", "/about"} else "text/plain"
            )
            if self.path == "/":
                self.send_header("Set-Cookie", f"session={cookie}")
                if self.headers.get("Origin"):
                    self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                    self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(bodies.get(self.path, "not found").encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{server.server_port}/"
        command = (
            [sys.executable, "-m", "vibesec"]
            if entrypoint == "module"
            else [str(installed_command())]
        )
        result = subprocess.run(
            [*command, "scan", str(tmp_path), "--url", target],
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert result.returncode == 0, result.stderr
    assert "Runtime: enabled" in result.stdout
    assert "Source: static" in result.stdout and "Source: runtime" in result.stdout
    assert "Git HEAD resource exposed" in result.stdout
    assert "Untrusted test Origin" in result.stdout
    assert "Pages Crawled: 2" in result.stdout
    assert secret not in result.stdout + result.stderr
    assert cookie not in result.stdout + result.stderr
    assert len(requests) == 9
