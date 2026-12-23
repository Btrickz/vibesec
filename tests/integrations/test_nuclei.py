import json
import os
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.resources import files
from pathlib import Path
from threading import Thread
from unittest.mock import Mock

import pytest

from vibesec.findings.confidence import Confidence
from vibesec.findings.severity import Severity
from vibesec.integrations import nuclei
from vibesec.integrations.models import ProcessResult, Status
from vibesec.integrations.registry import trusted_registry

TARGET = "http://127.0.0.1:4567/"
RULE = "fixture-health"
SECRET = "synthetic-private-value"
SUCCESS = ProcessResult(Status.COMPLETED, 0)


@pytest.fixture
def catalog(monkeypatch):
    metadata = nuclei.TemplateMetadata(
        "Fixture marker",
        "fixture",
        Severity.INFO,
        Confidence.POTENTIAL,
        "Review locally.",
        "GET",
        "body",
        "fixture",
    )
    monkeypatch.setattr(nuclei, "_CATALOG", {RULE: metadata})


def event(**changes):
    data = {
        "template-id": RULE,
        "type": "http",
        "matcher-status": True,
        "url": TARGET,
        "matched-at": TARGET + SECRET + "?token=" + SECRET,
        "info": {"name": SECRET, "severity": "critical"},
        "request": SECRET,
        "response": SECRET,
        "curl-command": SECRET,
        "extracted-results": [SECRET],
        "template-path": SECRET,
    }
    return json.dumps(data | changes).encode()


def report(data, *, process=SUCCESS, err=b"", confirmed=True):
    return nuclei.normalize_report(process, data, err, target=TARGET, coverage_confirmed=confirmed)


def test_no_scan_entry_point(tmp_path):
    runner = Mock()
    adapter = nuclei.NucleiAdapter()
    assert adapter.execute(runner, tmp_path).status == Status.SKIPPED
    with pytest.raises(ValueError):
        adapter.arguments(tmp_path)
    with pytest.raises(ValueError):
        adapter.parse(b"", b"", 0)
    assert runner.mock_calls == []
    assert [a.scanner_id for a in trusted_registry().list()] == ["gitleaks", "semgrep"]
    with pytest.raises(ValueError):
        nuclei.trusted_template(RULE)


def test_trusted_version_lookup(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    name = "nuclei.exe" if os.name == "nt" else "nuclei"
    for directory in (project, tmp_path):
        binary = directory / name
        binary.write_bytes(b"mock")
        binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(project))
    adapter = nuclei.NucleiAdapter()
    runner = Mock()
    assert not adapter.available(project)
    assert adapter.version(runner, project) is None
    runner.run.assert_not_called()
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (project, tmp_path))))
    assert adapter.available(project)

    def run(executable, args, *, project_path, consume, environment):
        assert Path(executable) == tmp_path / name
        assert args == ["-no-color", "-disable-update-check", "-version"]
        assert project_path.is_dir() and not project_path.is_relative_to(project)
        assert all(value == str(project_path) for value in environment.values())
        consume(b"", version_line + b"\n[INF] config path: synthetic-private", 0)
        return SUCCESS

    runner.run.side_effect = run
    version_line = b"[INF] Nuclei Engine Version: v3.11.1"
    assert adapter.version(runner, project) == "3.11.1"
    version_line = b"[\x1b[34mINF\x1b[0m] Nuclei Engine Version: v3.11.1"
    assert adapter.version(runner, project) == "3.11.1"
    for invalid_line in (
        b"v3.11.1",
        version_line + b"-dev",
        version_line + b"\n" + version_line,
        b"[INF] Nuclei Engine Version: v3.11.0",
    ):
        version_line = invalid_line
        assert adapter.version(runner, project) is None


@pytest.mark.parametrize(
    "target",
    [
        "https://127.0.0.1",
        "http://localhost",
        "http://example.org",
        "http://127.1",
        "http://127.0.0.1@elsewhere",
        "http://[::ffff:127.0.0.1]",
        TARGET + "x",
        TARGET + "?target=elsewhere",
        TARGET + "#",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        TARGET + "\n",
        "http://[::1%25zone]",
    ],
)
def test_target_rejections(target):
    with pytest.raises(ValueError):
        nuclei.loopback_target(target)
    assert nuclei.normalize_report(SUCCESS, b"", b"", target=target).status == Status.INVALID_OUTPUT


def test_profile_is_fixed_and_has_no_runnable_selection():
    assert nuclei.loopback_target("http://[::1]:123") == "http://[::1]:123/"
    assert nuclei.loopback_target("http://127.0.0.1:80") == "http://127.0.0.1/"
    assert nuclei.PROFILE_FLAGS == (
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


@pytest.mark.parametrize("name", ["../outside", "/outside", "https://example.org/t", "C:\\other"])
def test_resource_paths_must_be_identifiers(monkeypatch, name):
    monkeypatch.setattr(nuclei, "_CATALOG", {name: None})
    with pytest.raises(ValueError, match="Unknown bundled"):
        nuclei.trusted_template(name)


def test_template_subset(tmp_path, monkeypatch):
    template_id = "vibesec-diagnostic-marker"
    document = json.loads(nuclei.trusted_template(template_id))
    (request,) = document["http"]
    monkeypatch.setattr(nuclei, "_TEMPLATE_DIR", tmp_path)
    resource = tmp_path / (template_id + ".json")
    for invalid in (
        document | {"code": []},
        document | {"id": "other"},
        document | {"http": [request, request]},
        *(
            document | {"http": [request | extra]}
            for extra in (
                {"path": ["https://example.org/"]},
                {"method": "POST"},
                {"method": "GET"},
                {"matchers-condition": "or"},
                {"redirects": True},
                {"raw": []},
                {"headers": {}},
                {"matchers": [{"type": "dsl"}]},
            )
        ),
    ):
        resource.write_text(json.dumps(invalid))
        with pytest.raises(ValueError, match="Unsupported bundled"):
            nuclei.trusted_template(template_id)


def test_matches_private_deduplicated_and_keyed_per_scan(catalog):
    raw = b"\r\n".join([event(), event(), event(**{"matched-at": TARGET + SECRET + "2"})])
    result = report(raw)
    assert result.status == Status.COMPLETED
    assert len(result.findings) == 2
    first, second = result.findings
    assert first.id != second.id and first.id != report(raw).findings[0].id
    assert first.title == "Fixture marker" and first.severity == Severity.INFO
    assert first.confidence == Confidence.POTENTIAL and first.remediation == "Review locally."
    assert first.evidence == "Loopback path /[redacted]?[redacted]"
    # IDs are random hex, which can contain short values such as the port by chance.
    public = repr(result)
    for finding in result.findings:
        assert SECRET not in finding.id
        public = public.replace(finding.id, "")
    for private in (SECRET, "127.0.0.1", "4567", "critical"):
        assert private not in public


@pytest.mark.parametrize(
    "bad",
    [
        b"{",
        b"[]",
        b"\xff",
        b'{"x":1,"x":2}',
        b"{}" + b" " + b"{}",
        b"[NaN]",
        event(**{"template-id": "unrecognized"}),
        event(type="dns"),
        event(**{"matcher-status": False}),
        event(**{"matched-at": "http://127.0.0.1:4568/"}),
        event(url="http://example.org"),
        event(**{"matched-at": "https://127.0.0.1:4567/"}),
        event(ip="192.0.2.1"),
        event(**{"matched-at": "http://user:secret@127.0.0.1:4567/"}),
        event(error=SECRET),
        event(host=SECRET),
        event(interaction={"payload": SECRET}),
    ],
)
def test_invalid_or_mixed_report(catalog, bad):
    assert report(bad).status == Status.INVALID_OUTPUT
    result = report(bad + b"\n" + event())
    assert result.status == Status.PARTIAL and len(result.findings) == 1
    assert SECRET not in repr(result)


def test_empty_requires_confirmed_coverage_and_clean_execution():
    assert report(b"").status == Status.COMPLETED
    assert report(b"", confirmed=False).status == Status.PARTIAL
    result = report(b"", err=SECRET.encode())
    assert result.status == Status.PARTIAL and SECRET not in repr(result)
    assert report(b"", process=ProcessResult(Status.COMPLETED, 1)).status == Status.FAILED


@pytest.mark.parametrize(
    "status",
    [
        Status.TIMED_OUT,
        Status.OUTPUT_LIMIT,
        Status.FAILED,
        Status.UNAVAILABLE,
        Status.PARTIAL,
        Status.SKIPPED,
    ],
)
def test_process_failure_is_preserved(status):
    result = report(event(), process=ProcessResult(status, warnings=(SECRET,)))
    assert result.status == status and not result.findings
    assert SECRET not in repr(result)


def test_bounded_capture(catalog):
    assert report(b"x" * (nuclei.MAX_BYTES + 1)).status == Status.OUTPUT_LIMIT
    assert report(b"", err=b"x" * (nuclei.MAX_BYTES + 1)).status == Status.OUTPUT_LIMIT
    assert report(b"x" * (nuclei.MAX_LINE + 1)).status == Status.OUTPUT_LIMIT
    result = report(b"\n".join([event()] * (nuclei.MAX_RECORDS + 1)))
    assert result.status == Status.OUTPUT_LIMIT and len(result.findings) == 1


@pytest.mark.parametrize("case", ["match", "clean", "redirect"])
def test_local_fixture_contract(case, tmp_path):
    """Exercise the fixture with a Python client. No native engine or matcher runs here."""
    observed = []
    body_marker = b"VIBESEC_FIXTURE_MARKER_44B"
    header_marker = "VIBESEC_PUBLIC_DIAGNOSTIC_44B"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def reply(self):
            observed.append((self.command, self.path))
            self.send_response(302 if case == "redirect" else 200)
            if case == "redirect":
                self.send_header("Location", "/redirect-sentinel")
            if case == "match":
                self.send_header("X-Fixture-Diagnostic", header_marker)
            self.send_header("Set-Cookie", "fixture=" + SECRET)
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body_marker if case == "match" else b"fixture only")

        do_GET = do_HEAD = reply

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        worker.start()
        try:
            runner = Mock()
            assert nuclei.NucleiAdapter().execute(runner, tmp_path).status == Status.SKIPPED
            assert runner.mock_calls == [] and observed == []
            for method in ("GET", "HEAD"):
                client = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
                try:
                    client.request(method, "/")
                    response = client.getresponse()
                    assert response.status == (302 if case == "redirect" else 200)
                    assert (body_marker in response.read()) == (case == "match" and method == "GET")
                    assert (response.getheader("X-Fixture-Diagnostic") == header_marker) == (
                        case == "match"
                    )
                finally:
                    client.close()
        finally:
            server.shutdown()
            worker.join(timeout=2)
    assert observed == [("GET", "/"), ("HEAD", "/")]


@pytest.mark.parametrize(
    ("rule", "method", "part", "marker"),
    [
        ("vibesec-fixture-marker", "GET", "body", "VIBESEC_FIXTURE_MARKER_44B"),
        ("vibesec-diagnostic-marker", "HEAD", "header", "VIBESEC_PUBLIC_DIAGNOSTIC_44B"),
    ],
)
def test_bundled_marker_resource_and_synthetic_report(rule, method, part, marker):
    resource = files("vibesec.integrations").joinpath("rules", "nuclei", rule + ".json")
    template = json.loads(nuclei.trusted_template(rule))
    assert json.loads(resource.read_bytes()) == template
    assert template["http"] == [
        {
            "method": method,
            "path": ["{{BaseURL}}/"],
            "matchers-condition": "and",
            "matchers": [
                {"type": "status", "status": [200]},
                {"type": "word", "part": part, "words": [marker]},
            ],
        }
    ]
    result = report(event(**{"template-id": rule, "response": "Set-Cookie: token=" + SECRET}))
    assert result.status == Status.COMPLETED
    (finding,) = result.findings
    assert finding.severity == Severity.INFO and finding.confidence == Confidence.POTENTIAL
    assert SECRET not in repr(result) and marker not in repr(result)
