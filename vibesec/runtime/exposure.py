"""Six explicit resource checks; content signatures are required for findings."""

import json
import re
from urllib.parse import urlsplit

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.runtime.client import RuntimeClient, RuntimePage
from vibesec.runtime.models import finding
from vibesec.static.common import SENSITIVE_NAME, credential_like, redact

EXPOSURE_PATHS = (
    "/.env",
    "/.git/HEAD",
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
)
ENV_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$")


def check_exposure(page: RuntimePage, path: str) -> list[Finding]:
    if page.status_code != 200 or page.truncated or urlsplit(page.url).path != path:
        return []
    text = page.text.strip()
    if page.content_type in {"text/html", "application/xhtml+xml"} or text.startswith("<"):
        return []
    if path == "/.git/HEAD" and re.fullmatch(
        r"ref: refs/(?:heads|tags)/[^\s]+|[a-fA-F0-9]{40}", text
    ):
        return [
            finding(
                "git-head",
                page.url,
                "Git HEAD resource exposed",
                "exposure",
                "The resource returned a valid Git HEAD signature. Further repository access "
                "was not attempted.",
                Severity.HIGH,
                Confidence.CONFIRMED,
                evidence="Valid Git HEAD signature; reference omitted.",
            )
        ]
    if path == "/.env":
        lines = [
            line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")
        ]
        matches = [ENV_ASSIGNMENT.fullmatch(line) for line in lines]
        if not matches or not all(matches):
            return []
        for match in matches:
            if match is None:
                continue
            name, value = match.groups()
            value = value.split(" #", 1)[0].strip().strip("\"'")
            if SENSITIVE_NAME.fullmatch(name) and credential_like(value):
                return [
                    finding(
                        "exposed-env",
                        page.url,
                        "Potentially sensitive environment file exposed",
                        "exposure",
                        "A successful response contained environment assignments and a "
                        "secret-like value. Credential validity has not been tested.",
                        Severity.HIGH,
                        Confidence.LIKELY,
                        evidence=f"Sensitive value: {redact(value)}",
                    )
                ]
    if path in {"/openapi.json", "/swagger.json"}:
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return []
        if (
            isinstance(data, dict)
            and isinstance(data.get("paths"), dict)
            and ("openapi" in data or "swagger" in data)
        ):
            return [
                finding(
                    "api-schema",
                    page.url,
                    "Public API schema observed",
                    "exposure",
                    "An API specification is available. This is informational "
                    "and may be intentional.",
                    Severity.INFO,
                    Confidence.LIKELY,
                )
            ]
    return []


def scan_exposure(client: RuntimeClient) -> list[Finding]:
    parsed = urlsplit(client.target_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    findings: list[Finding] = []
    for path in EXPOSURE_PATHS:
        page = client.request(base + path)
        if page is not None:
            findings.extend(check_exposure(page, path))
    return findings
