"""All tests and their Python CLI subprocesses are restricted to loopback networking."""

import os
from pathlib import Path

import pytest

from tests._network_guard import install

install()


@pytest.fixture(autouse=True)
def guard_child_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    root = Path(__file__).resolve().parents[1]
    existing = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv(
        "PYTHONPATH",
        os.pathsep.join(
            [str(root / "tests" / "guard"), str(root)] + ([existing] if existing else [])
        ),
    )
