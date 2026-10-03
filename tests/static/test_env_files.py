from pathlib import Path

import pytest

from vibesec.static.env_files import scan_env_files
from vibesec.static.secrets import scan_secrets


def test_sensitive_env(tmp_path: Path) -> None:
    secret = "unmistakablePassword987!"
    (tmp_path / ".env").write_text(f"DB_PASSWORD={secret}\n")
    findings = scan_env_files(tmp_path)
    assert len(findings) == 2
    assert all(secret not in (f.evidence or "") for f in findings)


@pytest.mark.parametrize("value", ["your_api_key_here", "example", "changeme", "<token>"])
def test_example_placeholders(tmp_path: Path, value: str) -> None:
    (tmp_path / ".env.example").write_text(f"API_KEY={value}\n")
    assert scan_env_files(tmp_path) == []
    assert scan_secrets(tmp_path) == []


def test_real_value_in_example(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text("JWT_SECRET=someLongSensitiveValue999")
    assert len(scan_env_files(tmp_path)) == 1
