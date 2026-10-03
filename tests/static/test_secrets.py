from pathlib import Path

import pytest

from vibesec.static.common import redact
from vibesec.static.secrets import scan_secrets


@pytest.mark.parametrize(
    "value",
    [
        "ghp_" + "Abc123" * 6,
        "AKIA" + "A1B2" * 4,
        "sk_live_" + "Abc123" * 6,
        "Bearer " + "aB12" * 8,
        "-----BEGIN RSA PRIVATE KEY-----",
        'password = "aComplexPass123!"',
    ],
)
def test_secrets(tmp_path: Path, value: str) -> None:
    (tmp_path / "app.ts").write_text(value)
    findings = scan_secrets(tmp_path)
    assert findings
    assert all(f.file == Path("app.ts") and f.line == 1 for f in findings)
    assert all(value not in (f.evidence or "") for f in findings)


@pytest.mark.parametrize(
    "value", ["hello world", "your_api_key_here", "example", "changeme", "<token>"]
)
def test_false_positives(tmp_path: Path, value: str) -> None:
    (tmp_path / "app.ts").write_text(
        f'const label = "{value}";\nAPI_KEY="{value}"'
        if value != "hello world"
        else 'const label = "hello world";'
    )
    assert scan_secrets(tmp_path) == []


def test_redaction() -> None:
    assert redact("short") == "[redacted]"
    assert redact("sk_test_123456789abcdef") == "sk_t****cdef"


def test_variable_references_are_not_hardcoded_secrets(tmp_path: Path) -> None:
    (tmp_path / "server.ts").write_text(
        "const API_KEY = configuration.apiKey;\nconst SECRET_KEY = getSecret();"
    )
    assert scan_secrets(tmp_path) == []


@pytest.mark.parametrize("kind", ["binary", "encoding", "large", "generated"])
def test_unsafe_files_skipped(tmp_path: Path, kind: str) -> None:
    file = tmp_path / "app.ts"
    token = b"ghp_" + b"Abc123" * 6
    if kind == "generated":
        file = tmp_path / "node_modules" / "app.ts"
        file.parent.mkdir()
    data = {
        "binary": b"\x00" + token,
        "encoding": b"\xff" + token,
        "large": token + b" " * (1024 * 1024),
        "generated": token,
    }[kind]
    file.write_bytes(data)
    assert scan_secrets(tmp_path) == []
