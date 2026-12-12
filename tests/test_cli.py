from pathlib import Path

import pytest
from rich.console import Console

from vibesec.cli import main
from vibesec.core.context import ScanContext
from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.integrations.models import IntegrationResult, Status
from vibesec.reporting.console import print_summary


def test_summary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "VibeSec" in output
    assert "Unknown" in output
    assert "Security Findings" in output
    assert "No findings" in output
    assert "Requested checks completed" in output
    assert "External scanners not requested: gitleaks, semgrep" in output
    assert "Nuclei: disabled" in output


@pytest.mark.parametrize("kind", ["missing", "file", "malformed", "invalid-schema"])
def test_invalid_project(tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str) -> None:
    target = tmp_path
    if kind == "missing":
        target = tmp_path / "missing"
    elif kind == "file":
        target = tmp_path / "file.txt"
        target.touch()
    else:
        (tmp_path / "package.json").write_text(
            "{" if kind == "malformed" else '{"dependencies": null}'
        )
    assert main(["scan", str(target)]) == 1
    error = capsys.readouterr().err
    assert "Error:" in error
    assert "Traceback" not in error


@pytest.mark.parametrize("status", [Status.UNAVAILABLE, Status.FAILED, Status.PARTIAL])
def test_summary_distinguishes_incomplete_requested_scanners(tmp_path, status, capsys):
    findings = []
    if status == Status.PARTIAL:
        findings.append(
            Finding(
                "finding",
                "Test result",
                "Test",
                "secrets",
                Severity.HIGH,
                Confidence.POTENTIAL,
                "semgrep",
            )
        )
    context = ScanContext(
        tmp_path,
        findings=findings,
        integration_results=[
            IntegrationResult("gitleaks", Status.COMPLETED),
            IntegrationResult("semgrep", status, findings),
        ],
    )
    print_summary(context, Console(width=120))
    output = capsys.readouterr().out
    assert "gitleaks: completed" in output and f"semgrep: {status.value}" in output
    assert f"Requested checks incomplete: semgrep ({status.value})" in output
    assert "Requested checks completed" not in output
    if findings:
        assert "Source: semgrep" in output and "High: 1" in output
    else:
        assert "No findings reported from available coverage" in output


def test_summary_distinguishes_completed_with_findings(tmp_path, capsys):
    context = ScanContext(
        tmp_path,
        findings=[
            Finding(
                "finding",
                "Test result",
                "Test",
                "secrets",
                Severity.HIGH,
                Confidence.POTENTIAL,
                "static",
            ),
        ],
    )
    print_summary(context, Console(width=120))
    assert "Requested checks completed within configured limits. Findings reported." in (
        capsys.readouterr().out
    )
