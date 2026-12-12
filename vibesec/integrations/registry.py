"""Explicit registration and opt-in orchestration; no plugin discovery."""

from __future__ import annotations

import re
from pathlib import Path

from vibesec.integrations.base import ScannerAdapter
from vibesec.integrations.models import IntegrationResult, Status
from vibesec.integrations.runner import ProcessRunner


class ScannerRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, ScannerAdapter] = {}

    def register(self, adapter: ScannerAdapter) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", adapter.scanner_id):
            raise ValueError("Invalid scanner identifier")
        if adapter.scanner_id in self._adapters:
            raise ValueError("Duplicate scanner identifier")
        self._adapters[adapter.scanner_id] = adapter

    def get(self, scanner_id: str) -> ScannerAdapter | None:
        return self._adapters.get(scanner_id)

    def list(self) -> tuple[ScannerAdapter, ...]:
        return tuple(self._adapters.values())

    def execute(self, scanner_ids: tuple[str, ...], project_path: Path) -> list[IntegrationResult]:
        results = []
        runner = ProcessRunner()
        for scanner_id in dict.fromkeys(scanner_ids):
            adapter = self.get(scanner_id)
            if adapter is None:
                results.append(
                    IntegrationResult(
                        "unknown", Status.SKIPPED, warnings=["Scanner is not registered."]
                    )
                )
                continue
            if adapter.scan_type != "static":
                results.append(
                    IntegrationResult(
                        adapter.scanner_id,
                        Status.SKIPPED,
                        limitations=["Runtime adapter execution is disabled."],
                    )
                )
                continue
            try:
                results.append(adapter.execute(runner, project_path))
            except Exception:
                results.append(
                    IntegrationResult(
                        adapter.scanner_id,
                        Status.FAILED,
                        warnings=["External adapter failed; existing results are retained."],
                    )
                )
        return results


def trusted_registry() -> ScannerRegistry:
    from vibesec.integrations.gitleaks import GitleaksAdapter
    from vibesec.integrations.semgrep import SemgrepAdapter

    registry = ScannerRegistry()
    registry.register(GitleaksAdapter())
    registry.register(SemgrepAdapter())
    return registry
