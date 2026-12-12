"""Offline foundation for the restricted Nuclei adapter. No scan launch path."""

import json
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.integrations.base import ScannerAdapter
from vibesec.integrations.models import IntegrationResult, ProcessResult, Status
from vibesec.integrations.runner import ProcessRunner, resolve_executable
from vibesec.runtime.client import normalize_url, origin
from vibesec.runtime.privacy import Identities, report_url

SUPPORTED = "3.11.1"
MAX_BYTES = 128 * 1024
MAX_LINE = 8192
MAX_RECORDS = 64
# Fixed switches for profile review only. Deliberately lacks target and template arguments.
PROFILE_FLAGS = (
    "-type",
    "http",
    "-disable-redirects",
    "-no-httpx",
    "-no-stdin",
    "-no-interactsh",
    "-disable-update-check",
    "-concurrency",
    "1",
    "-bulk-size",
    "1",
    "-rate-limit",
    "1",
    "-retries",
    "0",
    "-timeout",
    "2",
    "-response-size-read",
    "65536",
    "-jsonl",
    "-omit-raw",
    "-omit-template",
    "-no-color",
)
_TEMPLATE_DIR = Path(__file__).resolve().parent / "rules" / "nuclei"


@dataclass(frozen=True)
class TemplateMetadata:
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    remediation: str
    method: str
    part: str
    marker: str


_CATALOG = MappingProxyType(
    {
        "vibesec-fixture-marker": TemplateMetadata(
            "Synthetic fixture marker observed",
            "fixture",
            Severity.INFO,
            Confidence.POTENTIAL,
            "Confirm this marker belongs to the controlled fixture.",
            "GET",
            "body",
            "VIBESEC_FIXTURE_MARKER_44B",
        ),
        "vibesec-diagnostic-marker": TemplateMetadata(
            "Synthetic diagnostic marker observed",
            "fixture",
            Severity.INFO,
            Confidence.POTENTIAL,
            "Confirm the fixture intentionally returns this public diagnostic marker.",
            "HEAD",
            "header",
            "VIBESEC_PUBLIC_DIAGNOSTIC_44B",
        ),
    }
)


def loopback_target(value: str) -> str:
    """Authorize one literal HTTP loopback origin, with no DNS or URL interpretation tricks."""
    match = re.fullmatch(r"http://(?:127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?/?", value)
    if not match or (match[1] and int(match[1]) > 65535):
        raise ValueError("Expected a literal HTTP loopback origin")
    return normalize_url(value).rstrip("/") + "/"


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    raise ValueError("Invalid JSON constant")


def _decode(data: bytes) -> object:
    return json.loads(
        data.decode("utf-8"), object_pairs_hook=_unique_keys, parse_constant=_invalid_constant
    )


def trusted_template(template_id: str) -> bytes:
    """Read one allowlisted JSON resource (YAML subset), with one root GET or HEAD."""
    if template_id not in _CATALOG or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", template_id):
        raise ValueError("Unknown bundled template")
    path = _TEMPLATE_DIR / (template_id + ".json")
    try:
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError
        with path.open("rb") as stream:
            data = stream.read(MAX_LINE + 1)
        if len(data) > MAX_LINE:
            raise ValueError
        document = _decode(data)
        # Exact shape also excludes DSL, extra paths, matcher extensions and template variables.
        rule = _CATALOG[template_id]
        permitted = {
            "id": template_id,
            "info": {"name": template_id, "author": "vibesec", "severity": "info"},
            "http": [
                {
                    "method": rule.method,
                    "path": ["{{BaseURL}}/"],
                    "matchers-condition": "and",
                    "matchers": [
                        {"type": "status", "status": [200]},
                        {"type": "word", "part": rule.part, "words": [rule.marker]},
                    ],
                }
            ],
        }
        if document == permitted:
            return json.dumps(permitted).encode("ascii")
    except (ValueError, OSError, RuntimeError):
        pass
    raise ValueError("Unsupported bundled template resource")


def _finding(event: object, target: str, identities: Identities) -> Finding:
    if not isinstance(event, dict) or event.get("type") != "http":
        raise ValueError("Unexpected event")
    if event.get("matcher-status") is not True or any(
        event.get(key) for key in ("error", "interaction", "is_fuzzing_result", "global-matchers")
    ):
        raise ValueError("Unsupported event")
    template_id = event.get("template-id")
    metadata = _CATALOG.get(template_id) if isinstance(template_id, str) else None
    if metadata is None:
        raise ValueError("Unrecognized match")
    expected = origin(target)
    for field in ("url", "matched-at"):
        value = event.get(field)
        if not isinstance(value, str) or not value.startswith("http://") or "#" in value:
            raise ValueError("Invalid reported location")
        # Compare the literal authority as well as the normalized origin.
        authority = urlsplit(value).netloc
        if origin(loopback_target("http://" + authority)) != expected or origin(value) != expected:
            raise ValueError("Unexpected reported origin")
    scheme, host, port = expected
    for key, allowed in (
        ("ip", (host,)),
        ("port", (str(port),)),
        ("scheme", (scheme,)),
        ("host", (host, urlsplit(target).netloc)),
    ):
        if key in event and event[key] not in allowed:
            raise ValueError("Inconsistent location")
    location = normalize_url(event["matched-at"])
    # The authority (including the internal port) is private even for loopback.
    display = urlsplit(report_url(location))
    return Finding(
        id="nuclei:" + identities.fingerprint(template_id, location),
        title=metadata.title,
        category=metadata.category,
        severity=metadata.severity,
        confidence=metadata.confidence,
        remediation=metadata.remediation,
        source="nuclei",
        description="A reviewed HTTP template reported a match.",
        evidence="Loopback path " + display.path + ("?[redacted]" if display.query else ""),
    )


def normalize_report(
    process: ProcessResult,
    stdout: bytes,
    stderr: bytes,
    *,
    target: str,
    coverage_confirmed: bool = False,
) -> IntegrationResult:
    """Consume private capture. A clean exit alone cannot establish request coverage."""
    result = IntegrationResult("nuclei", process.status, duration=process.duration)
    if process.status != Status.COMPLETED:
        return result
    if process.exit_code != 0:
        result.status = Status.FAILED
        return result
    if len(stdout) > MAX_BYTES or len(stderr) > MAX_BYTES:
        result.status = Status.OUTPUT_LIMIT
        return result
    try:
        target = loopback_target(target)
    except ValueError:
        result.status = Status.INVALID_OUTPUT
        return result
    identities = Identities()
    findings = {}
    invalid = False
    lines = stdout.removesuffix(b"\n").split(b"\n", MAX_RECORDS) if stdout else []
    for line in lines[:MAX_RECORDS]:
        if len(line) > MAX_LINE:
            result.status = Status.OUTPUT_LIMIT
            break
        try:
            item = _finding(_decode(line), target, identities)
            findings[item.id] = item
        except (ValueError, RecursionError):
            invalid = True
    result.findings = list(findings.values())
    if len(lines) > MAX_RECORDS:
        result.status = Status.OUTPUT_LIMIT
    elif result.status != Status.OUTPUT_LIMIT:
        if invalid and not findings:
            result.status = Status.INVALID_OUTPUT
        elif invalid or stderr or not coverage_confirmed:
            result.status = Status.PARTIAL
    return result


class NucleiAdapter(ScannerAdapter):
    scanner_id = "nuclei"
    name = "Nuclei"
    scan_type = "runtime"
    executable = "nuclei"

    def arguments(self, project_path: Path) -> list[str]:
        raise ValueError("Nuclei scan execution is disabled")

    def parse(self, stdout: bytes, stderr: bytes, exit_code: int) -> list[Finding]:
        raise ValueError("An authorized scope and process result are required")

    def version(self, runner: ProcessRunner, project_path: Path) -> str | None:
        """Version-only probe, never invoked by scan or availability discovery."""
        versions: list[bytes] = []

        def consume(out: bytes, err: bytes, code: int) -> None:
            if code or len(out) + len(err) > MAX_LINE:
                return
            for line in (out + b"\n" + err).splitlines():
                if b"Nuclei Engine Version:" in line:
                    line = line.strip()
                    for prefix in (b"[INF] ", b"[\x1b[34mINF\x1b[0m] "):
                        if line.startswith(prefix):
                            line = line[len(prefix) :]
                            break
                    versions.append(line)

        try:
            binary = resolve_executable(self.executable, project_path)
            if binary is None:
                return None
            with tempfile.TemporaryDirectory(prefix="vibesec-nuclei-") as directory:
                root = Path(directory).resolve()
                if root.is_relative_to(project_path.resolve()):
                    return None
                result = runner.run(
                    str(binary),
                    ["-no-color", "-disable-update-check", "-version"],
                    project_path=root,
                    consume=consume,
                    environment={
                        key: str(root) for key in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME")
                    },
                )
        except (OSError, ValueError):
            return None
        expected = f"Nuclei Engine Version: v{SUPPORTED}".encode("ascii")
        return SUPPORTED if result.status == Status.COMPLETED and versions == [expected] else None
