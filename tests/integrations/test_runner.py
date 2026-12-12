import os
import sys
import time
from pathlib import Path

import pytest

from vibesec.integrations.models import Status
from vibesec.integrations.runner import ProcessRunner, resolve_executable

SECRET = "syntheticSecret987654321"


def execute(tmp_path: Path, code: str, **limits: object):
    captured = []
    result = ProcessRunner(**limits).run(
        sys.executable,
        ["-c", code],
        project_path=tmp_path,
        consume=lambda out, err, status: captured.append((out, err, status)),
    )
    return result, captured


def test_success_and_nonzero_exit(tmp_path: Path) -> None:
    result, captured = execute(tmp_path, "import sys; print('ok'); sys.exit(7)")
    assert result.status == Status.COMPLETED
    assert result.exit_code == 7 and captured == [
        (b"ok\r\n" if os.name == "nt" else b"ok\n", b"", 7)
    ]
    assert result.duration > 0


def test_missing_and_bad_directory(tmp_path: Path) -> None:
    runner = ProcessRunner()
    assert (
        runner.run("vibesec-missing-tool-123", [], project_path=tmp_path).status
        == Status.UNAVAILABLE
    )
    assert runner.run(sys.executable, [], project_path=tmp_path / "missing").status == Status.FAILED


def test_startup_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import vibesec.integrations.runner as module

    def denied(*args, **kwargs):
        raise PermissionError(SECRET)

    monkeypatch.setattr(module.subprocess, "Popen", denied)
    result = ProcessRunner().run(sys.executable, [], project_path=tmp_path)
    assert result.status == Status.FAILED and SECRET not in repr(result)


def test_timeout_cleanup(tmp_path: Path) -> None:
    result, captured = execute(tmp_path, "import time; time.sleep(20)", timeout=0.2)
    assert result.status == Status.TIMED_OUT and result.exit_code is not None
    assert result.duration < 6 and not captured


@pytest.mark.parametrize("stream", ["stdout", "stderr", "both"])
def test_limits(tmp_path: Path, stream: str) -> None:
    code = "import os\n"
    code += "for i in range(10000):\n"
    if stream in {"stdout", "both"}:
        code += " os.write(1,b'x'*4096)\n"
    if stream in {"stderr", "both"}:
        code += " os.write(2,b'y'*4096)\n"
    result, captured = execute(tmp_path, code, stdout_limit=1000, stderr_limit=700)
    assert result.status == Status.OUTPUT_LIMIT
    assert result.stdout_bytes <= 1000 and result.stderr_bytes <= 700
    assert not captured and result.exit_code is not None


def test_literal_arguments_and_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEY", SECRET)
    monkeypatch.setenv("PYTHONPATH", SECRET)
    captured = []
    value = "a space; $(echo danger) & | > marker"
    code = (
        "import os,sys; print(sys.argv[1]); print(os.environ.get('API_KEY')); "
        "print(os.environ.get('PYTHONPATH'))"
    )
    result = ProcessRunner().run(
        sys.executable,
        ["-c", code, value],
        project_path=tmp_path,
        consume=lambda out, err, status: captured.append(out.decode()),
    )
    assert result.status == Status.COMPLETED
    assert captured[0].splitlines() == [value, "None", "None"]
    assert not (tmp_path / "marker").exists()


def test_resolution_rejects_project_binary_and_relative_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / ("fake.exe" if os.name == "nt" else "fake")
    binary.write_bytes(b"untrusted")
    binary.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + ".")
    assert resolve_executable(str(binary), tmp_path) is None
    assert resolve_executable("fake", tmp_path) is None
    assert resolve_executable("./fake", tmp_path) is None
    assert resolve_executable(sys.executable, tmp_path) is not None


@pytest.mark.parametrize("suffix", [".cmd", ".bat", ".ps1", ".sh"])
def test_wrappers_rejected(tmp_path: Path, suffix: str) -> None:
    # Binary is outside the scanned subdirectory, so this tests type policy, not containment.
    target = tmp_path / "project"
    target.mkdir()
    script = tmp_path / ("tool" + suffix)
    script.write_text("#!/bin/sh\necho nope")
    script.chmod(0o755)
    assert resolve_executable(str(script), target) is None


def test_output_privacy_and_parser_error(tmp_path: Path) -> None:
    result, captured = execute(
        tmp_path, f"import sys; print('{SECRET}'); sys.stderr.write('{SECRET}')"
    )
    assert captured and SECRET not in repr(result)

    def invalid(out, err, status):
        raise ValueError(out.decode())

    failed = ProcessRunner().run(
        sys.executable, ["-c", f"print('{SECRET}')"], project_path=tmp_path, consume=invalid
    )
    assert failed.status == Status.INVALID_OUTPUT and SECRET not in repr(failed)


@pytest.mark.skipif(
    os.name == "nt", reason="POSIX session/group cleanup; Windows uses best-effort taskkill"
)
def test_descendant_pipe_cleanup(tmp_path: Path) -> None:
    code = (
        "import subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', "
        "\"import time\\nwith open('heartbeat', 'wb', buffering=0) as beat:\\n"
        " for _ in range(400):\\n  beat.write(b'x'); time.sleep(.05)\"])\n"
        "time.sleep(20)"
    )
    result, _ = execute(tmp_path, code, timeout=1)
    assert result.status == Status.TIMED_OUT and result.duration < 4
    heartbeat = tmp_path / "heartbeat"
    count = heartbeat.stat().st_size
    assert count > 0
    time.sleep(0.3)
    assert heartbeat.stat().st_size == count, "Descendant kept running after timeout"


def test_balanced_output_drain(tmp_path: Path) -> None:
    result, captured = execute(
        tmp_path, "import os\nfor i in range(30):\n os.write(1,b'x'*4096)\n os.write(2,b'y'*4096)"
    )
    assert result.status == Status.COMPLETED
    assert len(captured[0][0]) == len(captured[0][1]) == 30 * 4096


def test_invalid_arguments_and_directory_availability(tmp_path: Path) -> None:
    assert ProcessRunner().run(sys.executable, "-c", project_path=tmp_path).status == Status.FAILED
    from tests.integrations.test_base import TestAdapter

    assert not TestAdapter().available(tmp_path / "missing")
