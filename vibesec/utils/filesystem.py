import json
import os
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from vibesec.config import IGNORED_DIRECTORIES
from vibesec.core.exceptions import VibeSecError


def validate_directory(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    if not resolved.is_dir():
        raise VibeSecError(f"Project directory does not exist or is not a directory: {resolved}")
    return resolved


def read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return data


def read_toml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    return tomllib.loads(path.read_text(encoding="utf-8-sig"))


def iter_project_files(path: Path) -> Iterator[Path]:
    def on_error(error: OSError) -> None:
        raise error

    for root, directories, files in os.walk(path, followlinks=False, onerror=on_error):
        directories[:] = sorted(
            name
            for name in directories
            if name not in IGNORED_DIRECTORIES and not (Path(root) / name).is_symlink()
        )
        for name in sorted(files):
            candidate = Path(root) / name
            if not candidate.is_symlink():
                yield candidate
