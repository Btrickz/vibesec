from collections import Counter
from pathlib import Path

import pytest

from vibesec.core.scanner import scan
from vibesec.static.env_files import scan_env_files
from vibesec.static.secrets import scan_secrets
from vibesec.utils import filesystem


@pytest.mark.parametrize("directory", ["NODE_MODULES", ".GIT", ".VENV", "BUILD", "DIST", ".CACHE"])
def test_case_insensitive_ignores(tmp_path: Path, directory: str) -> None:
    path = tmp_path / directory / "key.pem"
    path.parent.mkdir()
    path.write_text("-----BEGIN PRIVATE KEY-----")
    assert scan_secrets(tmp_path) == []


@pytest.mark.parametrize("filename", ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"])
def test_extensionless_keys(tmp_path: Path, filename: str) -> None:
    (tmp_path / filename).write_text("-----BEGIN OPENSSH PRIVATE KEY-----")
    assert scan_secrets(tmp_path)


def test_binary_extensionless_key(tmp_path: Path) -> None:
    (tmp_path / "id_rsa").write_bytes(b"\x00-----BEGIN RSA PRIVATE KEY-----")
    assert scan_secrets(tmp_path) == []


def test_static_content_read_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "app.ts").write_text('const PASSWORD="realPassword987";')
    reads: Counter[Path] = Counter()
    original = filesystem.read_source_text

    def counted(path: Path) -> str | None:
        reads[path] += 1
        return original(path)

    monkeypatch.setattr(filesystem, "read_source_text", counted)
    assert scan(tmp_path).findings
    assert reads[tmp_path / "app.ts"] == 1


def test_standalone_env_scan_does_not_read_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.ts").touch()
    (tmp_path / ".env").touch()
    reads: list[str] = []
    original = filesystem.read_source_text

    def counted(path: Path) -> str | None:
        reads.append(path.name)
        return original(path)

    monkeypatch.setattr(filesystem, "read_source_text", counted)
    scan_env_files(tmp_path)
    assert reads == [".env"]
