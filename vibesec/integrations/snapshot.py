"""Bounded private snapshots of verified, byte-preserved source files."""

import os
import tempfile
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from vibesec import config
from vibesec.utils.filesystem import eligible, iter_project_files, read_source_bytes
from vibesec.utils.secure_files import directory, write_verified


@dataclass
class SnapshotCoverage:
    skipped: Counter[str] = field(default_factory=Counter)
    files: int = 0
    bytes: int = 0

    @property
    def incomplete(self) -> bool:
        return bool(self.skipped["unsafe_or_unreadable"] or self.skipped["budget"])

    def messages(self) -> list[str]:
        return [
            "Snapshot preparation budget exhausted; coverage incomplete."
            if reason == "budget"
            else f"Snapshot omitted {count} entries ({reason})."
            for reason, count in sorted(self.skipped.items())
            if count
        ]


def private_root(directory_path: str, project: Path) -> Path:
    root = Path(directory_path).absolute()
    if root.resolve(strict=True) != root or root.is_relative_to(project.resolve(strict=True)):
        raise ValueError("Invalid private snapshot root")
    with directory(root):
        pass
    return root


@contextmanager
def private_snapshot_root(project: Path, *, prefix: str) -> Iterator[Path]:
    # Windows TEMP can use 8.3 names. Canonicalize the configured parent before
    # creating the fresh child, then verify the child as usual.
    parent = Path(tempfile.gettempdir()).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix=prefix, dir=parent) as directory_path:
        yield private_root(directory_path, project)


def populate_snapshot(
    project: Path,
    source: Path,
    *,
    javascript_only: bool = False,
    coverage: SnapshotCoverage | None = None,
    max_files: int | None = None,
    max_bytes: int | None = None,
    seconds: float | None = None,
) -> dict[str, Path]:
    coverage = coverage if coverage is not None else SnapshotCoverage()
    max_files = config.SNAPSHOT_MAX_FILES if max_files is None else max_files
    max_bytes = config.SNAPSHOT_MAX_BYTES if max_bytes is None else max_bytes
    seconds = config.SNAPSHOT_SECONDS if seconds is None else seconds
    if min(max_files, max_bytes, seconds) <= 0:
        raise ValueError("Invalid snapshot budgets")
    project = project.absolute()
    source = source.absolute()
    root = private_root(str(source.parent), project)
    if source.parent != root or source.name != "source":
        raise ValueError("Invalid snapshot destination")
    with directory(root) as parent:
        if os.name == "nt":
            source.mkdir(mode=0o700)
        else:
            os.mkdir(source.name, mode=0o700, dir_fd=parent)
    manifest = {}
    ends_at = time.monotonic() + seconds

    def expired() -> bool:
        if time.monotonic() >= ends_at:
            coverage.skipped["budget"] = 1
            return True
        return False

    for path in iter_project_files(project, counts=coverage.skipped, stop=expired):
        if (
            not eligible(path)
            or path.name.lower() in {".gitleaks.toml", ".gitleaksignore", ".semgrepignore"}
            or javascript_only
            and path.suffix not in {".js", ".jsx", ".ts", ".tsx"}
        ):
            coverage.skipped["unsupported_or_policy"] += 1
            continue
        if coverage.files >= max_files:
            coverage.skipped["budget"] = 1
            break
        data = read_source_bytes(path, project, coverage.skipped)
        if data is None:
            continue
        if expired() or coverage.bytes + len(data) > max_bytes:
            coverage.skipped["budget"] = 1
            break
        relative = path.relative_to(project)
        write_verified(source, source / relative, data)
        manifest[relative.as_posix()] = relative
        coverage.files += 1
        coverage.bytes += len(data)
    return manifest
