import json
import os
import tomllib
from collections import Counter
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from vibesec.config import IGNORED_DIRECTORIES, MAX_SOURCE_BYTES
from vibesec.core.exceptions import VibeSecError
from vibesec.utils.secure_files import read_verified, unsafe

LOCATION_MAP_FORMAT = "vibesec-location-map"
LOCATION_MAP_HEADER = f'{{\n  "format": "{LOCATION_MAP_FORMAT}",'.encode()


def validate_directory(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.is_dir():
        raise VibeSecError("Project directory does not exist or is not a directory.")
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


def iter_project_files(
    path: Path, *, counts: Counter[str] | None = None, stop: Callable[[], bool] | None = None
) -> Iterator[Path]:
    def on_error(error: OSError) -> None:
        if counts is None:
            raise error
        counts["unsafe_or_unreadable"] += 1

    for root, directories, files in os.walk(path, followlinks=False, onerror=on_error):
        if stop is not None and stop():
            return
        kept = []
        for name in sorted(directories):
            try:
                if name.casefold() in IGNORED_DIRECTORIES:
                    if counts is not None:
                        counts["excluded_directory"] += 1
                elif unsafe((Path(root) / name).lstat()):
                    if counts is not None:
                        counts["unsafe_or_unreadable"] += 1
                else:
                    kept.append(name)
            except OSError:
                if counts is not None:
                    counts["unsafe_or_unreadable"] += 1
        directories[:] = kept
        for name in sorted(files):
            if stop is not None and stop():
                return
            candidate = Path(root) / name
            yield candidate


_root = ContextVar("source_root", default=None)
_counts = ContextVar("source_counts", default=None)


def read_source_bytes(path: Path, root: Path, counts: Counter[str]) -> bytes | None:
    try:
        data = read_verified(root, path, MAX_SOURCE_BYTES)
        if len(data) > MAX_SOURCE_BYTES:
            raise OverflowError
        if data.startswith(LOCATION_MAP_HEADER):
            counts["private_location_map"] += 1
            return None
        if LOCATION_MAP_FORMAT.encode() in data and data.lstrip().startswith(
            (b"{", b"\xef\xbb\xbf")
        ):
            try:
                document = json.loads(data)
            except (ValueError, RecursionError):
                document = None
            if isinstance(document, dict) and document.get("format") == LOCATION_MAP_FORMAT:
                counts["private_location_map"] += 1
                return None
        text = data.decode("utf-8-sig")
        if b"\x00" in data or any(ord(c) < 32 and c not in "\n\r\t" for c in text):
            counts["binary_or_encoding"] += 1
            return None
        return data
    except (OverflowError, UnicodeError) as exc:
        counts["large" if isinstance(exc, OverflowError) else "binary_or_encoding"] += 1
    except (OSError, ValueError, RuntimeError):
        counts["unsafe_or_unreadable"] += 1
    return None


def read_source_text(path: Path) -> str | None:
    root = _root.get() or path.absolute().parent
    data = read_source_bytes(
        path.absolute(), root, _counts.get() if _counts.get() is not None else Counter()
    )
    return data.decode("utf-8-sig") if data is not None else None


def iter_source_files(
    root: Path, *, env_only: bool = False, counts: Counter[str] | None = None
) -> Iterator[tuple[Path, str]]:
    """Yield relative paths and safe text for source/config files only."""
    root = root.absolute()
    for path in iter_project_files(root, counts=counts):
        if env_only and path.name != ".env" and not path.name.startswith(".env."):
            continue
        if not eligible(path):
            continue
        token = _root.set(root)
        counter_token = _counts.set(counts)
        try:
            text = read_source_text(path)
        finally:
            _root.reset(token)
            _counts.reset(counter_token)
        if text is not None:
            yield path.relative_to(root), text

        # this is a comment for fun


def eligible(path: Path) -> bool:
    extensions = {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".vue",
        ".svelte",
        ".html",
        ".htm",
        ".sql",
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
    return (
        path.suffix.lower() in extensions
        or path.name.startswith(".env")
        or path.name in {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
    ) and (path.name not in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"})
