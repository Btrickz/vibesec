"""Reports name real files unless the user asks for aliases."""

import json
from pathlib import Path

import pytest
from rich.console import Console

from vibesec.cli import main
from vibesec.core.context import ScanContext
from vibesec.core.scanner import scan
from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.reporting.console import print_summary

SECRET_LINE = 'PASSWORD="syntheticPassword1234"'


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "private-project"
    (root / "server").mkdir(parents=True)
    (root / "server/config.py").write_text(SECRET_LINE)
    return root


def test_real_path_by_default(project, capsys):
    assert main(["scan", str(project)]) == 0
    output = capsys.readouterr().out
    assert "File: server/config.py" in output
    assert "private-project" not in output and "syntheticPassword1234" not in output


def test_private_paths(project, capsys):
    assert main(["scan", str(project), "--private-paths"]) == 0
    output = capsys.readouterr().out
    assert "File: source/" in output and "config.py" not in output


def test_location_map_implies_private_paths(project, tmp_path, capsys):
    destination = tmp_path / "map.json"
    assert main(["scan", str(project), "--location-map", str(destination)]) == 0
    output = capsys.readouterr().out
    assert "config.py" not in output
    ((alias, name),) = json.loads(destination.read_text())["files"].items()
    assert alias in output and name == "server/config.py"


def test_credential_in_path_is_still_hidden(tmp_path):
    token = "ghp_" + "Abc132" * 6
    (tmp_path / token).mkdir()
    (tmp_path / token / "app.py").write_text(SECRET_LINE)
    (finding,) = scan(tmp_path).findings
    assert finding.file.as_posix().startswith("source/")
    assert token not in repr(finding)


def test_long_paths_stay_whole_and_control_characters_are_escaped(tmp_path, capsys):
    path = Path("a" * 90) / "evil\x1b[2J\nHIGH.py"
    finding = Finding(
        "id", "Title", "Text", "secrets", Severity.HIGH, Confidence.POTENTIAL, "static", file=path
    )
    print_summary(ScanContext(tmp_path, findings=[finding]), Console(width=40))
    output = capsys.readouterr().out
    assert "a" * 90 + "/evil\\x1b[2J\\nHIGH.py" in output
    assert "\x1b[2J" not in output
