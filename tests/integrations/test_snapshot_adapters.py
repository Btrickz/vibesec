"""Both adapters retain findings and clean staging after preparation gaps."""

import sys
from pathlib import Path

import pytest

from tests.integrations.test_gitleaks import MockRunner as GitleaksRunner
from tests.integrations.test_gitleaks import row
from tests.integrations.test_semgrep import MockRunner as SemgrepRunner
from tests.integrations.test_semgrep import match, report
from vibesec.integrations import gitleaks, semgrep, snapshot
from vibesec.integrations.models import Status


@pytest.mark.parametrize("name", ["gitleaks", "semgrep"])
@pytest.mark.parametrize("process_status", [Status.COMPLETED, Status.TIMED_OUT, Status.FAILED])
def test_partial_snapshot_cleanup_and_preservation(tmp_path, monkeypatch, name, process_status):
    import json

    module = gitleaks if name == "gitleaks" else semgrep
    adapter = module.GitleaksAdapter() if name == "gitleaks" else module.SemgrepAdapter()
    if name == "gitleaks":
        monkeypatch.setattr(module, "resolve_executable", lambda *_: Path(sys.executable))
        runner = GitleaksRunner(json.dumps([row("app.js")]).encode(), 10, process_status)
    else:
        monkeypatch.setattr(module.SemgrepAdapter, "launch", lambda *_: (sys.executable, []))
        runner = SemgrepRunner(report([match()], scanned=["app.js"]), 1, process_status)
    (tmp_path / "app.js").write_bytes(b"// first\r\neval(req.query.input);\r\n")
    (tmp_path / "later.js").write_text("test")
    populate = module.populate_snapshot
    roots = []

    def bounded(project, source, **kwargs):
        roots.append(source.parent)
        manifest = populate(project, source, max_files=1, **kwargs)
        assert (source / "app.js").read_bytes() == (tmp_path / "app.js").read_bytes()
        return manifest

    monkeypatch.setattr(module, "populate_snapshot", bounded)
    result = adapter.execute(runner, tmp_path)
    assert result.status == (
        Status.PARTIAL if process_status == Status.COMPLETED else process_status
    )
    assert bool(result.findings) == (process_status == Status.COMPLETED)
    assert roots and all(not root.exists() for root in roots)
    assert any("budget" in warning for warning in result.warnings)


def test_bad_snapshot_preserves_static(tmp_path, monkeypatch):
    from vibesec.core.scanner import scan

    monkeypatch.setattr(gitleaks, "resolve_executable", lambda *_: Path(sys.executable))
    monkeypatch.setattr(gitleaks, "ProcessRunner", lambda: GitleaksRunner(), raising=False)
    import vibesec.integrations.registry as registry

    monkeypatch.setattr(registry, "ProcessRunner", GitleaksRunner)
    roots = []

    def fail(project, source, **kwargs):
        roots.append(source.parent)
        source.mkdir()
        raise OSError("syntheticPrivatePath")

    monkeypatch.setattr(gitleaks, "populate_snapshot", fail)
    (tmp_path / "app.py").write_text('PASSWORD="syntheticPassword987654"')
    context = scan(tmp_path, external_scanners=("gitleaks",))
    assert context.findings and context.integration_results[0].status == Status.FAILED
    assert "syntheticPrivatePath" not in repr(context)
    assert all(not path.exists() for path in roots)


def test_destination_link_rejected(tmp_path, monkeypatch):
    from vibesec.utils import secure_files

    project = tmp_path / "project"
    project.mkdir()
    (project / "sub").mkdir()
    (project / "sub/app.js").touch()
    original = snapshot.write_verified

    def unsafe_destination(root, path, data):
        # Existing directory replaced by a file must never be traversed.
        (root / "sub").write_text("sentinel")
        return original(root, path, data)

    monkeypatch.setattr(snapshot, "write_verified", unsafe_destination)
    with pytest.raises(OSError):
        snapshot.populate_snapshot(project, tmp_path / "source")
    assert not (tmp_path / "source/sub/app.js").exists()
    assert secure_files.relative(project, project / "a.js") == Path("a.js")


@pytest.mark.parametrize("name", ["gitleaks", "semgrep"])
def test_empty_inventory_skips_scan(tmp_path, monkeypatch, name):
    module = gitleaks if name == "gitleaks" else semgrep
    if name == "gitleaks":
        adapter = module.GitleaksAdapter()
        monkeypatch.setattr(module, "resolve_executable", lambda *_: Path(sys.executable))
        runner = GitleaksRunner()
    else:
        adapter = module.SemgrepAdapter()
        monkeypatch.setattr(module.SemgrepAdapter, "launch", lambda *_: (sys.executable, []))
        runner = SemgrepRunner()
    original = runner.run

    def version_only(executable, arguments, **kwargs):
        assert arguments == ["version"] or "--version" in arguments
        return original(executable, arguments, **kwargs)

    monkeypatch.setattr(runner, "run", version_only)
    result = adapter.execute(runner, tmp_path)
    assert result.status == Status.SKIPPED and not result.findings
    assert any("No eligible" in warning for warning in result.warnings)
