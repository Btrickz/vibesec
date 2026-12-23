"""Build scan-local aliases and export only the locations a user requested."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path, PureWindowsPath

from vibesec.findings.models import Finding
from vibesec.runtime.privacy import DEFAULT_IDENTITIES, Identities
from vibesec.utils.filesystem import LOCATION_MAP_FORMAT
from vibesec.utils.patterns import TOKEN
from vibesec.utils.secure_files import write_verified

_current: ContextVar[SourceLocations | None] = ContextVar("source_locations", default=None)


def source_path(path: Path) -> str:
    """Accept only safe, unambiguous repository-relative names."""
    name = path.as_posix()
    if (
        not path.parts
        or path.anchor
        or PureWindowsPath(name).anchor
        or ".." in path.parts
        or any(char in name for char in "\\:\x00")
    ):
        raise ValueError("Invalid source location")
    return name


def map_destination(path: Path) -> Path:
    destination = path.expanduser().absolute()
    if destination.suffix.lower() != ".json" or destination.name.lower() in {
        "package.json",
        "package-lock.json",
        "tsconfig.json",
    }:
        raise ValueError("Use a new JSON filename outside project manifest names")
    return destination


def manifest_path(value: object, source: Path, manifest: dict[str, Path]) -> Path:
    """Resolve engine path spellings through the verified staging manifest."""
    if not isinstance(value, str) or "\x00" in value:
        raise ValueError("Invalid scanner location")
    name = value.replace("\\", "/")
    path = Path(name)
    if ".." in path.parts or name.startswith("//"):
        raise ValueError("Invalid scanner location")
    if path.is_absolute():
        path = path.relative_to(source)
    entry = manifest.get(source_path(path))
    if entry is None or source_path(entry) != path.as_posix():
        raise ValueError("Unknown scanner location")
    return entry


class SourceLocations:
    def __init__(self, *, collect: bool = False, private: bool = True):
        self._identities = Identities()
        self._private = private or collect
        self._paths: dict[str, str] | None = {} if collect else None

    def alias(self, path: Path) -> Path:
        """Return the path to report: the real one, or an opaque alias in private mode."""
        name = source_path(path)
        # A credential used as a file or directory name must never reach a report.
        if not self._private and not TOKEN.search(name):
            return path
        alias = "source/" + self._identities.fingerprint("source-path", name)
        if self._paths is not None and self._paths.setdefault(alias, name) != name:
            raise ValueError("Source alias collision")
        return Path(alias)

    def static_id(self, rule: str, path: Path, line: int | None, identifier: str) -> str:
        return static_id(self._identities, rule, path, line, identifier)

    def write(self, destination: Path, findings: Iterable[Finding]) -> None:
        if self._paths is None:
            raise ValueError("Source location collection is disabled")
        used = {finding.file.as_posix() for finding in findings if finding.file is not None}
        paths = {alias: self._paths[alias] for alias in sorted(used & self._paths.keys())}
        body = json.dumps({"format": LOCATION_MAP_FORMAT, "version": 1, "files": paths}, indent=2)
        path = map_destination(destination)
        write_verified(path.parent, path, body.encode("utf-8") + b"\n")


@contextmanager
def source_locations(*, collect: bool = False, private: bool = True) -> Iterator[SourceLocations]:
    locations = SourceLocations(collect=collect, private=private)
    token = _current.set(locations)
    try:
        yield locations
    finally:
        _current.reset(token)


def current_locations() -> SourceLocations:
    return _current.get() or SourceLocations()


def active_locations() -> SourceLocations | None:
    return _current.get()


def static_id(
    identities: Identities, rule: str, path: Path, line: int | None, identifier: str
) -> str:
    return "static:" + identities.fingerprint(rule, source_path(path), str(line), identifier)


def standalone_static_id(rule: str, path: Path, line: int | None, identifier: str) -> str:
    return static_id(DEFAULT_IDENTITIES, rule, path, line, identifier)
