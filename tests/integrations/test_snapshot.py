"""Deterministic snapshot boundary, byte fidelity and coverage regressions."""

import os
import subprocess
from pathlib import Path

import pytest

from vibesec.integrations import snapshot
from vibesec.static.secrets import scan_secrets
from vibesec.utils import filesystem, secure_files

SENTINEL = b'PASSWORD="outsideSyntheticSentinel987654"'


def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    return root


@pytest.mark.parametrize("javascript_only", [False, True])
@pytest.mark.parametrize(
    "data",
    [
        b"// first\neval(req.query.input);\n",
        b"// first\r\neval(req.query.input);\r\n",
        b"// first\r\neval(req.query.input);\n// last\r\n",
        b"\xef\xbb\xbf// first\neval(req.query.input);\n",
        "// café\nconst PASSWORD='syntheticPassword987';\n".encode(),
    ],
)
def test_exact_bytes_and_line_two(tmp_path, javascript_only, data):
    root = project(tmp_path)
    (root / "app.ts").write_bytes(data)
    coverage = snapshot.SnapshotCoverage()
    manifest = snapshot.populate_snapshot(
        root, tmp_path / "source", javascript_only=javascript_only, coverage=coverage
    )
    assert manifest == {"app.ts": Path("app.ts")}
    assert (tmp_path / "source/app.ts").read_bytes() == data
    assert coverage.files == 1 and coverage.bytes == len(data) and not coverage.incomplete
    if b"PASSWORD" in data:
        (finding,) = scan_secrets(root)
        assert finding.line == 2


def link(path, target, directory=False):
    if os.name == "nt" and directory:
        result = subprocess.run(
            ["cmd.exe", "/c", "mklink", "/J", str(path), str(target)],
            capture_output=True,
            timeout=5,
        )
        if result.returncode != 0 and b"Access is denied" in result.stderr:
            pytest.skip("This environment denies Windows junction creation")
        assert result.returncode == 0
    else:
        try:
            path.symlink_to(target, target_is_directory=directory)
        except OSError as exc:
            if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
                pytest.skip("Windows file symlink creation requires developer mode or privilege")
            raise


@pytest.mark.parametrize("directory", [False, True])
def test_outside_links(tmp_path, directory):
    root = project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app.py").write_bytes(SENTINEL)
    link(
        root / ("linked" if directory else "app.py"),
        outside if directory else outside / "app.py",
        directory,
    )
    coverage = snapshot.SnapshotCoverage()
    assert snapshot.populate_snapshot(root, tmp_path / "source", coverage=coverage) == {}
    assert not list((tmp_path / "source").rglob("*.py"))
    assert scan_secrets(root) == []
    assert coverage.incomplete and coverage.skipped["unsafe_or_unreadable"]


@pytest.mark.parametrize("replace_parent", [False, True])
def test_replacement_before_handle_open(tmp_path, monkeypatch, replace_parent):
    root = project(tmp_path)
    parent = root / "sub"
    parent.mkdir()
    original_path = parent / "app.py"
    original_path.write_text('PASSWORD="insideSynthetic987"')
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app.py").write_bytes(SENTINEL)
    original_directory = secure_files.directory
    from contextlib import contextmanager

    @contextmanager
    def replaced(directory_root, subpath=Path(), **kwargs):
        if directory_root == root and subpath == Path("sub"):
            if replace_parent:
                parent.rename(root / "old")
                parent.mkdir()
                (parent / "app.py").write_bytes(SENTINEL)
            else:
                original_path.rename(parent / "old.py")
                original_path.write_bytes(SENTINEL)
        with original_directory(directory_root, subpath, **kwargs) as handle:
            yield handle

    monkeypatch.setattr(secure_files, "directory", replaced)
    counts = snapshot.SnapshotCoverage()
    # The original identity is sampled before the parent traversal hook.
    data = filesystem.read_source_bytes(original_path, root, counts.skipped)
    assert data is None and counts.incomplete
    assert "outsideSynthetic" not in repr(counts)


def test_destination_rejection(tmp_path):
    root = project(tmp_path)
    (root / "app.py").write_bytes(SENTINEL)
    with pytest.raises(ValueError):
        snapshot.populate_snapshot(root, root / "source")
    (tmp_path / "source").mkdir()
    with pytest.raises(FileExistsError):
        snapshot.populate_snapshot(root, tmp_path / "source")


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({"max_files": 2}, 2),
        ({"max_bytes": 5}, 1),
    ],
)
def test_budgets(tmp_path, options, expected):
    root = project(tmp_path)
    for index in range(8):
        (root / f"{index}.js").write_bytes(b"test")
    coverage = snapshot.SnapshotCoverage()
    manifest = snapshot.populate_snapshot(root, tmp_path / "source", coverage=coverage, **options)
    assert len(manifest) == expected
    assert coverage.incomplete and coverage.skipped["budget"]
    assert len(list((tmp_path / "source").iterdir())) == expected


def test_preparation_deadline(tmp_path, monkeypatch):
    root = project(tmp_path)
    (root / "app.js").write_text("test")
    clock = iter([0, 0, 0, 2])
    monkeypatch.setattr(snapshot.time, "monotonic", lambda: next(clock, 2))
    coverage = snapshot.SnapshotCoverage()
    assert snapshot.populate_snapshot(root, tmp_path / "source", coverage=coverage, seconds=1) == {}
    assert coverage.incomplete


def test_read_failures_and_deliberate_exclusions(tmp_path, monkeypatch):
    root = project(tmp_path)
    (root / "blocked.js").touch()
    (root / "large.js").write_bytes(b"x" * (filesystem.MAX_SOURCE_BYTES + 1))
    (root / "binary.js").write_bytes(b"\x00")
    (root / "other.svg").touch()
    real = filesystem.read_verified

    def denied(base, path, limit):
        if path.name == "blocked.js":
            raise PermissionError("private-file-name")
        return real(base, path, limit)

    monkeypatch.setattr(filesystem, "read_verified", denied)
    coverage = snapshot.SnapshotCoverage()
    assert snapshot.populate_snapshot(root, tmp_path / "source", coverage=coverage) == {}
    assert coverage.incomplete
    assert coverage.skipped == {
        "unsafe_or_unreadable": 1,
        "large": 1,
        "binary_or_encoding": 1,
        "unsupported_or_policy": 1,
    }
    assert "private-file-name" not in repr(coverage.messages())


def test_empty_inventory(tmp_path):
    root = project(tmp_path)
    coverage = snapshot.SnapshotCoverage()
    assert snapshot.populate_snapshot(root, tmp_path / "source", coverage=coverage) == {}
    assert not coverage.incomplete and coverage.files == 0
