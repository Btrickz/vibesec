import json
import os
import stat
import sys
from pathlib import Path

import pytest

from tests.integrations.test_gitleaks import row
from tests.integrations.test_semgrep import match, report
from vibesec.cli import main
from vibesec.core.scanner import scan
from vibesec.findings.locations import source_path
from vibesec.integrations import gitleaks, registry, semgrep
from vibesec.integrations.models import ProcessResult, Status
from vibesec.integrations.snapshot import populate_snapshot

SENSITIVE = "ghp_" + "Abc132" * 6
RELATIVE = Path(SENSITIVE) / "private-name.client.js"
OTHER = Path("other.client.js")
BODY = '"use client";\nconst API_KEY = "syntheticPassword1234";\n'


class DualRunner:
    def run(self, executable, arguments, *, project_path, consume, **kwargs):
        source = project_path / "source"
        staged = str(source / RELATIVE)
        if arguments == ["version"]:
            out, code = b"8.24.3", 0
        elif "--version" in arguments:
            out, code = b"1.189.0", 0
        elif arguments[0] == "dir":
            first = row(RELATIVE.as_posix()) | {"StartLine": 2, "EndLine": 2, "EndColumn": 5}
            absolute = first | {"File": staged}
            different_end = first | {"EndColumn": 6}
            distinct = first | {"Secret": "different", "Match": "different"}
            out, code = json.dumps([first, absolute, different_end, distinct]).encode(), 10
        else:
            first = match(RELATIVE.as_posix()) | {
                "start": {"line": 2, "col": 1},
                "end": {"line": 2, "col": 5},
            }
            absolute = first | {"path": staged}
            another = first | {"path": OTHER.as_posix()}
            out, code = report([first, absolute, another], scanned=[staged, OTHER.as_posix()]), 1
        consume(out, b"", code)
        return ProcessResult(Status.COMPLETED, code)


@pytest.fixture
def scanners(monkeypatch):
    monkeypatch.setattr(gitleaks, "resolve_executable", lambda *_: Path(sys.executable))
    monkeypatch.setattr(semgrep.SemgrepAdapter, "launch", lambda *_: (sys.executable, []))
    monkeypatch.setattr(registry, "ProcessRunner", DualRunner)


def test_shared_aliases_and_local_canonicalization(tmp_path, scanners, capsys):
    project = tmp_path / "private-project"
    (project / RELATIVE).parent.mkdir(parents=True)
    for path in (RELATIVE, OTHER):
        (project / path).write_text(BODY)
    destination = project / "private-export.json"
    args = ["scan", str(project), "--external", "gitleaks", "--external", "semgrep"]
    assert main([*args, "--location-map", str(destination)]) == 0
    public = capsys.readouterr().out
    data = json.loads(destination.read_text())
    assert data["format"] == "vibesec-location-map" and data["version"] == 1
    assert set(data["files"].values()) == {RELATIVE.as_posix(), OTHER.as_posix()}
    assert len(data["files"]) == 2
    assert all(alias in public for alias in data["files"])
    assert "Source position: 2:1 to 2:5" in public
    assert "private-project" not in public and SENSITIVE not in public
    assert "private-name.client.js" not in public and "other.client.js" not in public
    assert "syntheticPassword1234" not in destination.read_text()
    if os.name != "nt":
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600

    context = scan(project, external_scanners=("gitleaks", "semgrep"), private_paths=True)
    leaks, patterns = (result.findings for result in context.integration_results)
    assert len(leaks) == 3 and len({item.id for item in leaks}) == 3
    assert {item.end_column for item in leaks} == {5, 6}
    assert len(patterns) == 2 and patterns[0].file != patterns[1].file
    related = [finding for finding in context.findings if finding.file == leaks[0].file]
    assert {(item.source, item.category) for item in related} == {
        ("static", "secrets"),
        ("static", "frontend-exposure"),
        ("semgrep", "code-injection"),
        ("gitleaks", "secrets"),
    }
    assert len(related) == 6
    assert leaks[0].file.as_posix() not in data["files"]
    assert all(str(value) not in repr(context) for value in (SENSITIVE, project, RELATIVE.name))
    assert all(SENSITIVE not in item.id for item in context.findings)
    destination.rename(project / "renamed-map.json")
    (project / "renamed-map.json").write_text(json.dumps(data))
    assert set(populate_snapshot(project, tmp_path / "source")) == {
        RELATIVE.as_posix(),
        OTHER.as_posix(),
    }
    assert not (tmp_path / "source/renamed-map.json").exists()


def test_export_opt_in_and_exclusive(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text('PASSWORD="syntheticPassword1234"')
    assert main(["scan", "."]) == 0
    assert not (tmp_path / "locations.json").exists()
    existing = tmp_path / "private-destination.json"
    existing.write_bytes(b"keep me")
    assert main(["scan", ".", "--location-map", str(existing)]) == 1
    captured = capsys.readouterr()
    assert "already exists" in captured.err and existing.name not in captured.err
    assert existing.read_bytes() == b"keep me"


@pytest.mark.parametrize(
    "value",
    [
        "/outside.js",
        "C:app.js",
        "C:/outside.js",
        r"\\server\share\app.js",
        "../outside.js",
    ],
)
def test_invalid_source_names(value):
    with pytest.raises(ValueError, match="Invalid source location"):
        source_path(Path(value))


@pytest.mark.parametrize(
    "value",
    [
        "../app.js",
        "C:app.js",
        r"\\server\share\app.js",
        "outside.js",
    ],
)
def test_invalid_engine_paths(value, tmp_path):
    from vibesec.runtime.privacy import Identities

    manifest = {"app.js": Path("app.js")}
    with pytest.raises(ValueError):
        gitleaks.GitleaksAdapter()._parse(
            json.dumps([row(value)]).encode(), b"", 10, tmp_path, manifest, Identities()
        )
    with pytest.raises(ValueError):
        semgrep.SemgrepAdapter().normalize(
            report([match(value)]), 1, tmp_path, manifest, Identities()
        )
