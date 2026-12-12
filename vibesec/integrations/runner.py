"""Bounded subprocess execution for trusted adapters; this is not a sandbox."""

import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from vibesec import config
from vibesec.integrations.models import ProcessResult, Status


def controlled_environment() -> dict[str, str]:
    # No API keys, proxy credentials, PYTHONPATH, user HOME, or tool-specific settings.
    allowed = ("SystemRoot", "WINDIR", "TEMP", "TMP") if os.name == "nt" else ("TMPDIR",)
    result = {name: os.environ[name] for name in allowed if name in os.environ}
    result.update({"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "NO_COLOR": "1"})
    return result


def resolve_executable(executable: str, project_path: Path) -> Path | None:
    """Exclude cwd/relative PATH entries and anything resolving inside the scanned tree."""
    root = project_path.resolve(strict=True)
    if not root.is_dir() or not executable or "\x00" in executable:
        return None
    requested = Path(executable)
    candidates: list[Path] = []
    if requested.is_absolute():
        candidates = [requested]
    elif requested.name == executable:
        for entry in os.get_exec_path():
            directory = Path(entry)
            if not entry or not directory.is_absolute():
                continue
            # Look up only in this explicit directory, never implicit cwd on Windows.
            names = [executable]
            if os.name == "nt" and not requested.suffix:
                names = [executable + ".exe"]
            candidates.extend(directory / name for name in names)
    for candidate in candidates:
        try:
            if candidate.is_relative_to(root):
                continue
            resolved = candidate.resolve(strict=True)
            if resolved.is_relative_to(root) or not resolved.is_file():
                continue
            if os.name == "nt":
                if resolved.suffix.lower() != ".exe":
                    continue
            else:
                if resolved.suffix.lower() in {".sh", ".bat", ".cmd", ".ps1"}:
                    continue
                # Native executable only; scripts require a separately trusted interpreter adapter.
                with resolved.open("rb") as handle:
                    if handle.read(2) == b"#!":
                        continue
            if os.access(resolved, os.X_OK):
                return resolved
        except (OSError, ValueError):
            continue
    return None


def _terminate(process: subprocess.Popen[bytes]) -> None:
    if os.name == "nt":
        # Use an absolute OS binary rather than PATH lookup. Best effort tree cleanup.
        system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            subprocess.run(
                [str(system), "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
                env=controlled_environment(),
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    if process.poll() is None:
        process.kill()


class ProcessRunner:
    def __init__(
        self,
        *,
        timeout: float = config.EXTERNAL_PROCESS_TIMEOUT,
        stdout_limit: int = config.EXTERNAL_STDOUT_BYTES,
        stderr_limit: int = config.EXTERNAL_STDERR_BYTES,
    ) -> None:
        if timeout <= 0 or min(stdout_limit, stderr_limit) < 0:
            raise ValueError("Invalid external execution limits")
        self.timeout = timeout
        self.limits = (stdout_limit, stderr_limit)

    def run(
        self,
        executable: str,
        arguments: Sequence[str],
        *,
        project_path: Path,
        consume: Callable[[bytes, bytes, int], None] | None = None,
        environment: dict[str, str] | None = None,
    ) -> ProcessResult:
        """Only trusted adapter code supplies arguments/consumer; never source-file commands."""
        start = time.monotonic()
        child_environment = controlled_environment()
        allowed = {
            "SEMGREP_SETTINGS_FILE",
            "SEMGREP_ENABLE_VERSION_CHECK",
            "SEMGREP_SEND_METRICS",
            "HOME",
            "USERPROFILE",
            "XDG_CONFIG_HOME",
        }
        if environment:
            if environment.keys() - allowed:
                return ProcessResult(Status.FAILED, warnings=("Unsupported adapter environment.",))
            child_environment.update(environment)
        try:
            root = project_path.resolve(strict=True)
            if (
                not root.is_dir()
                or isinstance(arguments, (str, bytes))
                or not all(isinstance(arg, str) and "\x00" not in arg for arg in arguments)
            ):
                raise ValueError
            binary = resolve_executable(executable, root)
        except (OSError, ValueError):
            return ProcessResult(
                Status.FAILED, warnings=("Invalid scanner working directory or arguments.",)
            )
        if binary is None:
            return ProcessResult(Status.UNAVAILABLE, warnings=("Trusted executable unavailable.",))
        try:
            process = subprocess.Popen(
                [str(binary), *arguments],
                cwd=root,
                env=child_environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=os.name != "nt",
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
        except (OSError, ValueError):
            return ProcessResult(
                Status.FAILED,
                duration=time.monotonic() - start,
                warnings=("External process could not be started.",),
            )
        output = [bytearray(), bytearray()]
        exceeded = threading.Event()
        read_failed = threading.Event()

        def drain(index: int) -> None:
            stream = process.stdout if index == 0 else process.stderr
            assert stream is not None
            try:
                while chunk := os.read(stream.fileno(), 8192):
                    remaining = self.limits[index] - len(output[index])
                    output[index].extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        exceeded.set()
                        return
            except OSError:
                read_failed.set()
            finally:
                stream.close()

        readers = [threading.Thread(target=drain, args=(index,), daemon=True) for index in (0, 1)]
        for reader in readers:
            reader.start()
        status = Status.COMPLETED
        try:
            while process.poll() is None or any(reader.is_alive() for reader in readers):
                if exceeded.is_set():
                    status = Status.OUTPUT_LIMIT
                    break
                if time.monotonic() - start >= self.timeout:
                    status = Status.TIMED_OUT
                    break
                time.sleep(0.005)
            if exceeded.is_set():
                status = Status.OUTPUT_LIMIT
            if status != Status.COMPLETED:
                _terminate(process)
            process.wait(timeout=3)
            for reader in readers:
                reader.join(timeout=0.5)
            if read_failed.is_set() and status == Status.COMPLETED:
                status = Status.FAILED
            if status == Status.COMPLETED and consume is not None:
                try:
                    consume(bytes(output[0]), bytes(output[1]), process.returncode)
                except Exception:
                    # Adapter parser exceptions can embed raw output. Never expose them.
                    status = Status.INVALID_OUTPUT
        finally:
            if process.poll() is None:
                _terminate(process)
                process.wait(timeout=3)
            # Escaped descendants can hold pipe handles open. Do not block on buffered close.
            for stream, reader in zip((process.stdout, process.stderr), readers, strict=True):
                if stream is not None and not reader.is_alive():
                    stream.close()
        warnings = (
            ()
            if status == Status.COMPLETED
            else ("External execution incomplete; raw output withheld.",)
        )
        return ProcessResult(
            status,
            process.returncode,
            time.monotonic() - start,
            len(output[0]),
            len(output[1]),
            warnings,
        )
