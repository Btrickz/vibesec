import json
import sys
from pathlib import Path

import pytest

from vibesec.cli import main
from vibesec.core.scanner import scan
from vibesec.integrations.models import IntegrationResult, ProcessResult, Status
from vibesec.integrations.registry import trusted_registry
from vibesec.integrations.semgrep import SemgrepAdapter, rule_definitions
from vibesec.runtime.privacy import Identities

SECRET = "syntheticSensitiveValue987654"


def match(path="app.js", rule="vibesec-request-eval", col=1):
    return {
        "check_id": rule,
        "path": path,
        "start": {"line": 1, "col": col},
        "end": {"line": 1, "col": col + 3},
        "extra": {
            "message": SECRET,
            "lines": SECRET,
            "metavars": {"$X": SECRET},
            "dataflow_trace": SECRET,
            "severity": "ERROR",
        },
    }


def report(results=None, errors=None, scanned=None, skipped=None):
    return json.dumps(
        {
            "version": "1.189.0",
            "results": results or [],
            "errors": errors or [],
            "paths": {
                "scanned": scanned if scanned is not None else ["app.js"],
                "skipped": skipped or [],
            },
        }
    ).encode()


class MockRunner:
    def __init__(self, body=None, code=0, status=Status.COMPLETED, version=b"1.189.0"):
        self.body = body if body is not None else report()
        self.code, self.status, self.version_bytes = code, status, version
        self.roots = []

    def run(self, executable, arguments, *, project_path, consume, environment):
        self.roots.append(project_path)
        assert environment["HOME"] == str(project_path)
        assert environment["SEMGREP_SEND_METRICS"] == "off"
        if "--version" in arguments:
            try:
                consume(self.version_bytes, b"", 0)
                return ProcessResult(Status.COMPLETED)
            except Exception:
                return ProcessResult(Status.INVALID_OUTPUT)
        assert "--oss-only" in arguments and "--disable-nosem" in arguments
        assert "--no-autofix" in arguments and "--disable-version-check" in arguments
        assert "--no-rewrite-rule-ids" in arguments
        assert not list((project_path / "source").rglob(".semgrepignore"))
        assert not list((project_path / "source").rglob(".semgrep.yml"))
        assert (project_path / "vibesec.json").is_file()
        if self.status != Status.COMPLETED:
            return ProcessResult(self.status)
        try:
            consume(self.body, b"diagnostics " + SECRET.encode(), self.code)
            return ProcessResult(Status.COMPLETED, self.code)
        except Exception:
            return ProcessResult(Status.INVALID_OUTPUT, self.code)


def execute(tmp_path, monkeypatch, runner):
    monkeypatch.setattr(SemgrepAdapter, "launch", lambda *_: (sys.executable, []))
    (tmp_path / "app.js").write_text("eval(req.query.input);")
    (tmp_path / ".semgrepignore").write_text("*")
    (tmp_path / ".semgrep.yml").write_text("untrusted")
    result = SemgrepAdapter().execute(runner, tmp_path)
    assert all(not root.exists() for root in runner.roots)
    return result


def test_registration_selection_and_disabled(tmp_path, monkeypatch, capsys):
    assert trusted_registry().get("semgrep") is not None
    monkeypatch.setattr(SemgrepAdapter, "launch", lambda *_: None)
    assert main(["scan", str(tmp_path)]) == 0
    assert "External scanning: disabled" in capsys.readouterr().out
    assert main(["scan", str(tmp_path), "--external", "semgrep"]) == 0
    assert "semgrep: unavailable" in capsys.readouterr().out


@pytest.mark.parametrize("status", [Status.TIMED_OUT, Status.OUTPUT_LIMIT, Status.FAILED])
def test_transport_failures(tmp_path, monkeypatch, status):
    result = execute(tmp_path, monkeypatch, MockRunner(status=status))
    assert result.status == status and not result.findings


def test_unsupported_version(tmp_path, monkeypatch):
    result = execute(tmp_path, monkeypatch, MockRunner(version=b"1.101.0"))
    assert result.status == Status.INVALID_OUTPUT


def test_empty_and_valid(tmp_path, monkeypatch):
    assert execute(tmp_path, monkeypatch, MockRunner()).status == Status.COMPLETED
    result = execute(tmp_path, monkeypatch, MockRunner(report([match(), match(), match(col=7)]), 1))
    assert result.status == Status.COMPLETED and len(result.findings) == 2
    assert SECRET not in repr(result)
    assert all(
        item.source == "semgrep" and item.confidence.value == "potential"
        for item in result.findings
    )


@pytest.mark.parametrize(
    "body,code",
    [(b"", 0), (b"{}", 0), (b"{", 0), (report(), 4), (report([match(rule="untrusted")]), 1)],
)
def test_invalid_reports(tmp_path, monkeypatch, body, code):
    result = execute(tmp_path, monkeypatch, MockRunner(body, code))
    assert result.status in {Status.INVALID_OUTPUT, Status.FAILED}
    assert SECRET not in repr(result)


@pytest.mark.parametrize(
    "errors,scanned,skipped,code",
    [
        ([{"message": SECRET, "type": "ParseError"}], ["app.js"], [], 3),
        ([], [], [], 0),
        ([], ["app.js"], [{"path": SECRET}], 0),
    ],
)
def test_partial(tmp_path, monkeypatch, errors, scanned, skipped, code):
    result = execute(
        tmp_path, monkeypatch, MockRunner(report([match()], errors, scanned, skipped), code)
    )
    assert result.status == Status.PARTIAL and result.findings
    assert SECRET not in repr(result)


@pytest.mark.parametrize("path", ["../escape.js", "/outside.js", "C:\\outside.js", "missing.js"])
def test_out_of_scope(path, tmp_path):
    with pytest.raises(ValueError):
        SemgrepAdapter().normalize(
            report([match(path)]), 1, tmp_path, {"app.js": Path("app.js")}, Identities()
        )


def test_sensitive_paths_and_ids(tmp_path):
    filename = SECRET + ".js"
    findings, _ = SemgrepAdapter().normalize(
        report([match(filename)], scanned=[filename]),
        1,
        tmp_path,
        {filename: Path(filename)},
        Identities(),
    )
    assert SECRET not in repr(findings)


def test_rule_fixtures_present_not_engine_execution():
    rules = rule_definitions()
    assert len(rules) == 7
    folder = Path(__file__).parent / "fixtures" / "semgrep"
    for rule_id, rule in rules.items():
        text = (folder / (rule_id.removeprefix("vibesec-") + ".js")).read_text()
        assert "ruleid: " + rule_id in text and "ok: " + rule_id in text
        assert rule["metadata"]["license"] == "Apache-2.0"
        assert rule["languages"] == ["javascript", "typescript"]


def test_multiple_preserves_other_results(tmp_path, monkeypatch, capsys):
    from tests.integrations.test_base import TestAdapter
    from vibesec.integrations.gitleaks import GitleaksAdapter

    monkeypatch.setattr(
        GitleaksAdapter,
        "execute",
        lambda self, runner, project: IntegrationResult(
            "gitleaks", Status.COMPLETED, findings=TestAdapter().parse(b"", b"", 3)
        ),
    )
    monkeypatch.setattr(SemgrepAdapter, "launch", lambda *_: None)
    (tmp_path / "app.py").write_text('PASSWORD="syntheticPassword987"')
    context = scan(tmp_path, external_scanners=("gitleaks", "semgrep"))
    assert context.findings
    assert len(context.integration_results[0].findings) == 1
    assert context.integration_results[1].status == Status.UNAVAILABLE
    assert any(item.source == "static" for item in context.findings)
    assert main(["scan", str(tmp_path), "--external", "gitleaks", "--external", "semgrep"]) == 0
    output = capsys.readouterr().out
    assert "gitleaks: completed" in output and "semgrep: unavailable" in output


def test_module_and_console_entrypoints_are_distinct(tmp_path, monkeypatch):
    import subprocess

    import vibesec.integrations.semgrep as module

    package = tmp_path / "semgrep"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "__main__.py").write_text("raise SystemExit(2)")
    (package / "entry.py").write_text("def main():\n    print('1.189.0')\n")
    metadata = tmp_path / "semgrep-1.189.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text("Name: semgrep\nVersion: 1.189.0\n")
    (metadata / "entry_points.txt").write_text("[console_scripts]\nsemgrep = semgrep.entry:main\n")
    prefix = "import sys; sys.path.insert(0,sys.argv[1]); "
    module_run = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            prefix + "import runpy; runpy.run_module('semgrep',run_name='__main__')",
            str(tmp_path),
        ],
        capture_output=True,
        timeout=5,
    )
    console_run = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            prefix + "from importlib.metadata import distribution; "
            "next(e for e in distribution('semgrep').entry_points "
            "if e.name=='semgrep').load()()",
            str(tmp_path),
        ],
        capture_output=True,
        timeout=5,
    )
    assert module_run.returncode == 2
    assert console_run.returncode == 0 and console_run.stdout.strip() == b"1.189.0"
    monkeypatch.setattr(module, "resolve_executable", lambda *_: None)
    assert SemgrepAdapter().launch(tmp_path) is None
    assert not SemgrepAdapter().available(tmp_path)


def test_environment_allowlist(tmp_path):
    from vibesec.integrations.runner import ProcessRunner

    result = ProcessRunner().run(
        sys.executable, [], project_path=tmp_path, environment={"API_KEY": SECRET}
    )
    assert result.status == Status.FAILED and SECRET not in repr(result)


def test_invalid_end_position(tmp_path):
    item = match()
    item["end"] = {"line": 0, "col": SECRET}
    with pytest.raises(ValueError):
        SemgrepAdapter().normalize(
            report([item]), 1, tmp_path, {"app.js": Path("app.js")}, Identities()
        )


def test_exit_zero_with_findings_is_not_success(tmp_path, monkeypatch):
    result = execute(tmp_path, monkeypatch, MockRunner(report([match()]), 0))
    assert result.status == Status.INVALID_OUTPUT and not result.findings


def test_real_windows_startup_error_is_failed_not_empty_success(tmp_path, monkeypatch):
    result = execute(tmp_path, monkeypatch, MockRunner(b"<ERROR: missing output>\r\n", 2))
    assert result.status == Status.FAILED
    assert result.findings == []


def test_old_non_windows_version_is_unsupported(tmp_path, monkeypatch):
    result = execute(tmp_path, monkeypatch, MockRunner(version=b"1.100.0"))
    assert result.status == Status.INVALID_OUTPUT
