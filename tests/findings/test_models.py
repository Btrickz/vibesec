from pathlib import Path

from vibesec.core.context import ScanContext
from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity


def test_finding_creation() -> None:
    finding = Finding(
        id="example-001",
        title="Example finding",
        description="Test model only",
        category="configuration",
        severity=Severity.HIGH,
        confidence=Confidence.LIKELY,
        source="unit-test",
        file=Path("app.py"),
        line=12,
        url="https://example.com",
        evidence="Example",
        remediation="Review configuration",
    )
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.LIKELY
    assert finding.line == 12
    assert finding.file == Path("app.py")


def test_optional_finding_fields() -> None:
    finding = Finding(
        "id", "Title", "Description", "test", Severity.INFO, Confidence.POTENTIAL, "test"
    )
    assert finding.file is None
    assert finding.line is None
    assert finding.url is None
    assert finding.evidence is None
    assert finding.remediation is None


def test_context_dependencies_are_independent() -> None:
    first = ScanContext(Path("first"))
    second = ScanContext(Path("second"))
    first.dependencies["react"] = "*"
    assert second.dependencies == {}
