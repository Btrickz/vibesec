import sys
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.integrations.base import ScannerAdapter
from vibesec.integrations.models import Status
from vibesec.integrations.runner import ProcessRunner


class TestAdapter(ScannerAdapter):
    __test__ = False
    scanner_id = "test-static"
    name = "Controlled Python fixture"
    scan_type = "static"
    executable = sys.executable

    def arguments(self, project_path: Path) -> list[str]:
        return ["-c", "import sys; print('syntheticPrivateValue987'); sys.exit(3)"]

    def parse(self, stdout: bytes, stderr: bytes, exit_code: int) -> list[Finding]:
        assert exit_code == 3
        return [
            Finding(
                "test-id",
                "Sanitized test result",
                "Controlled fixture only",
                "secrets",
                Severity.LOW,
                Confidence.POTENTIAL,
                self.scanner_id,
            )
        ]


def test_adapter_contract(tmp_path: Path) -> None:
    adapter = TestAdapter()
    assert adapter.available(tmp_path)
    assert adapter.version(ProcessRunner(), tmp_path) is None
    result = adapter.execute(ProcessRunner(), tmp_path)
    assert result.status == Status.COMPLETED
    assert isinstance(result.findings[0], Finding)
    assert "syntheticPrivateValue987" not in repr(result)


def test_unavailable_and_runtime_disabled(tmp_path: Path) -> None:
    adapter = TestAdapter()
    adapter.executable = "missing-1234"
    assert adapter.execute(ProcessRunner(), tmp_path).status == Status.UNAVAILABLE
    adapter.scan_type = "runtime"
    assert adapter.execute(ProcessRunner(), tmp_path).status == Status.SKIPPED
