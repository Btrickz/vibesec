from pathlib import Path

import httpx
import pytest

from tests.integrations.test_base import TestAdapter
from vibesec.core.scanner import scan
from vibesec.integrations.models import Status
from vibesec.integrations.registry import ScannerRegistry


def test_registration() -> None:
    registry = ScannerRegistry()
    assert registry.list() == () and registry.get("unknown") is None
    adapter = TestAdapter()
    registry.register(adapter)
    assert registry.get(adapter.scanner_id) is adapter
    assert registry.list() == (adapter,)
    with pytest.raises(ValueError, match="Duplicate"):
        registry.register(adapter)


def test_default_disabled_and_unknown(tmp_path: Path) -> None:
    registry = ScannerRegistry()
    registry.register(TestAdapter())
    context = scan(tmp_path, registry=registry)
    assert context.integration_results == []
    (result,) = registry.execute(("unknown",), tmp_path)
    assert result.status == Status.SKIPPED


def test_adapter_failure_preserves_builtin_results(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text('PASSWORD="syntheticPassword987"')

    class Broken(TestAdapter):
        def arguments(self, project_path):
            raise ValueError("syntheticPrivateValue987")

    registry = ScannerRegistry()
    registry.register(Broken())
    context = scan(
        tmp_path,
        "http://example.test",
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, headers={"Content-Type": "text/html"}, text="ok")
        ),
        external_scanners=("test-static",),
        registry=registry,
    )
    assert {"static", "runtime"} <= {item.source for item in context.findings}
    assert context.integration_results[0].status == Status.FAILED
    assert "syntheticPrivateValue987" not in repr(context)


def test_adapter_findings_collected(tmp_path: Path) -> None:
    registry = ScannerRegistry()
    registry.register(TestAdapter())
    context = scan(tmp_path, external_scanners=("test-static",), registry=registry)
    assert context.findings[0].source == "test-static"


def test_registry_blocks_runtime_before_execution(tmp_path: Path) -> None:
    class Runtime(TestAdapter):
        scan_type = "runtime"

        def execute(self, runner, project_path):
            pytest.fail("Runtime adapter must not execute")

    registry = ScannerRegistry()
    registry.register(Runtime())
    (result,) = registry.execute(("test-static",), tmp_path)
    assert result.status == Status.SKIPPED
