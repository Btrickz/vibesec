import json
from pathlib import Path

import pytest

from vibesec.cli import main
from vibesec.core.scanner import scan
from vibesec.integrations.gitleaks import GitleaksAdapter
from vibesec.integrations.models import ProcessResult, Status
from vibesec.integrations.registry import trusted_registry
from vibesec.runtime.privacy import Identities

SECRET = "syntheticCredential987654321"


class MockRunner:
    def __init__(self, body=b"[]", code=0, status=Status.COMPLETED, version=b"8.24.3"):
        self.body, self.code, self.status, self.version_bytes = body, code, status, version

    def run(self, executable, arguments, *, project_path, consume):
        if arguments == ["version"]:
            try:
                consume(self.version_bytes, b"", 0)
                return ProcessResult(Status.COMPLETED)
            except Exception:
                return ProcessResult(Status.INVALID_OUTPUT)
        assert "--report-path=-" in arguments and "--redact=100" in arguments
        assert "--ignore-gitleaks-allow" in arguments
        assert (project_path / "trusted.toml").read_text() == "[extend]\nuseDefault = true\n"
        assert not (project_path / "source/.gitleaks.toml").exists()
        assert not (project_path / "source/.gitleaksignore").exists()
        if self.status != Status.COMPLETED:
            return ProcessResult(self.status)
        try:
            consume(self.body, b"", self.code)
            return ProcessResult(Status.COMPLETED, self.code)
        except Exception:
            return ProcessResult(Status.INVALID_OUTPUT, self.code)


def row(file="app.py", column=1):
    return {
        "RuleID": "generic-api-key",
        "File": file,
        "StartLine": 1,
        "StartColumn": column,
        "Secret": SECRET,
        "Match": SECRET,
        "Description": SECRET,
        "Fingerprint": SECRET,
    }


def run(tmp_path, monkeypatch, runner):
    import vibesec.integrations.gitleaks as module

    monkeypatch.setattr(module, "resolve_executable", lambda *_: Path(__import__("sys").executable))
    (tmp_path / "app.py").write_text("API_KEY='" + SECRET + "'")
    (tmp_path / ".gitleaks.toml").write_text("untrusted")
    (tmp_path / ".gitleaksignore").write_text("untrusted")
    return GitleaksAdapter().execute(runner, tmp_path)


def test_registry_and_cli(tmp_path, monkeypatch, capsys):
    import vibesec.integrations.gitleaks as module

    assert trusted_registry().get("gitleaks") is not None
    monkeypatch.setattr(module, "resolve_executable", lambda *_: None)
    assert main(["scan", str(tmp_path), "--external", "gitleaks"]) == 0
    assert "unavailable" in capsys.readouterr().out
    assert main(["scan", str(tmp_path)]) == 0
    assert "External scanning: disabled" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["scan", str(tmp_path), "--external", "arbitrary.exe"])


def test_valid_and_dedup(tmp_path, monkeypatch):
    body = json.dumps([row(), row(), row(column=8)]).encode()
    result = run(tmp_path, monkeypatch, MockRunner(body, 10))
    assert result.status == Status.COMPLETED and len(result.findings) == 2
    assert SECRET not in repr(result)
    assert len({item.id for item in result.findings}) == 2
    assert all(
        item.source == "gitleaks" and not item.file.is_absolute() for item in result.findings
    )


@pytest.mark.parametrize(
    "body,code",
    [
        (b"[]", 0),
        (b"null", 0),
        (b"", 0),
        (b"{", 10),
        (b"{}", 0),
        (b"[]", 10),
        (json.dumps([row()]).encode(), 0),
    ],
)
def test_report_contract(tmp_path, monkeypatch, body, code):
    result = run(tmp_path, monkeypatch, MockRunner(body, code))
    expected = Status.COMPLETED if body in {b"[]", b"null"} and code == 0 else Status.INVALID_OUTPUT
    assert result.status == expected


@pytest.mark.parametrize(
    "status", [Status.TIMED_OUT, Status.OUTPUT_LIMIT, Status.FAILED, Status.UNAVAILABLE]
)
def test_failures(tmp_path, monkeypatch, status):
    result = run(tmp_path, monkeypatch, MockRunner(status=status))
    assert result.status == status and result.findings == []


def test_unsupported_version(tmp_path, monkeypatch):
    result = run(tmp_path, monkeypatch, MockRunner(version=b"9.0.0"))
    assert result.status == Status.INVALID_OUTPUT


def test_execution_error_not_findings(tmp_path, monkeypatch):
    result = run(tmp_path, monkeypatch, MockRunner(b"[]", 1))
    assert result.status == Status.FAILED and not result.findings


@pytest.mark.parametrize("file", ["../outside.py", "/outside.py", "C:\\private.py", "missing.py"])
def test_untrusted_paths(tmp_path, file):
    with pytest.raises(ValueError):
        GitleaksAdapter()._parse(
            json.dumps([row(file)]).encode(),
            b"",
            10,
            tmp_path,
            {"app.py": Path("app.py")},
            Identities(),
        )


def test_sensitive_path_and_rule(tmp_path):
    item = row(SECRET + ".py")
    found = GitleaksAdapter()._parse(
        json.dumps([item]).encode(),
        b"",
        10,
        tmp_path,
        {SECRET + ".py": Path(SECRET + ".py")},
        Identities(),
    )
    assert SECRET not in repr(found)
    item["RuleID"] = "../" + SECRET
    with pytest.raises(ValueError):
        GitleaksAdapter()._parse(json.dumps([item]).encode(), b"", 10, tmp_path, {}, Identities())


def test_failure_preserves_builtin(tmp_path, monkeypatch):
    import vibesec.integrations.gitleaks as module

    monkeypatch.setattr(module, "resolve_executable", lambda *_: None)
    (tmp_path / "app.py").write_text('PASSWORD="syntheticPassword987"')
    context = scan(tmp_path, external_scanners=("gitleaks",))
    assert context.findings and all(f.source == "static" for f in context.findings)
    assert context.integration_results[0].status == Status.UNAVAILABLE
