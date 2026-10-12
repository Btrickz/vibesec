import json
import os
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from vibesec.config import IGNORED_DIRECTORIES, MAX_SOURCE_BYTES
from vibesec.core.exceptions import VibeSecError


def validate_directory(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.is_dir():
        raise VibeSecError(f"Project directory does not exist or is not a directory: {resolved}")
    return resolved


def read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    text = read_source_text(path)
    if text is None:
        raise ValueError("JSON manifest could not be safely read")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return data


def read_toml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    text = read_source_text(path)
    if text is None:
        raise ValueError("TOML manifest could not be safely read")
    return tomllib.loads(text)


def iter_project_files(path: Path) -> Iterator[Path]:
    def on_error(error: OSError) -> None:
        raise error

    for root, directories, files in os.walk(path, followlinks=False, onerror=on_error):
        directories[:] = sorted(
            name
            for name in directories
            if name.casefold() not in IGNORED_DIRECTORIES and not (Path(root) / name).is_symlink()
        )
        for name in sorted(files):
            candidate = Path(root) / name
            if not candidate.is_symlink():
                yield candidate


def read_source_text(path: Path) -> str | None:
    """Read bounded UTF-8 text without following file symlinks or exposing errors."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
            return None
        with path.open("rb") as handle:
            data = handle.read(MAX_SOURCE_BYTES + 1)
        if len(data) > MAX_SOURCE_BYTES or b"\x00" in data:
            return None
        text = data.decode("utf-8-sig")
        if any(ord(char) < 32 and char not in "\n\r\t" for char in text):
            return None
        return text
    except (OSError, UnicodeError):
        return None


def iter_source_files(root: Path, *, env_only: bool = False) -> Iterator[tuple[Path, str]]:
    """Yield relative paths and safe text for source/config files only."""
    extensions = {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",
        ".conf",
        ".sh",
        ".pem",
        ".key",
        ".txt",
        ".env",
    }
    for path in iter_project_files(root):
        if env_only and path.name != ".env" and not path.name.startswith(".env."):
            continue
        if (
            path.suffix.lower() not in extensions
            and not path.name.startswith(".env")
            and path.name not in {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
        ):
            continue
        if path.name in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}:
            continue
        text = read_source_text(path)
        if text is not None:
            yield path.relative_to(root), text






        #this is a comment for fun
