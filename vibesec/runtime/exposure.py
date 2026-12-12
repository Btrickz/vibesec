"""The same six explicit resources, with conservative content and credential validation."""

import json
import re
from urllib.parse import unquote, urlsplit

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.runtime.client import RuntimeClient, RuntimePage
from vibesec.runtime.models import finding
from vibesec.static.common import (
    SENSITIVE_NAME,
    credential_like,
    is_public_supabase,
    is_service_role,
    redact,
)

EXPOSURE_PATHS = (
    "/.env",
    "/.git/HEAD",
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
)
ENV_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$")


def environment_values(text: str) -> list[tuple[str, str]]:
    """Accept only assignment/comment records; support quoted multiline values."""
    lines = iter(text.lstrip("\ufeff").splitlines())
    records: list[tuple[str, str]] = []
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = ENV_ASSIGNMENT.fullmatch(line)
        if not match:
            return []
        name, value = match.groups()
        if value.startswith(('"', "'")):
            quote = value[0]
            content = value[1:]
            end = re.search(r"(?<!\\)" + re.escape(quote), content)
            while end is None:
                next_line = next(lines, None)
                if next_line is None:
                    return []
                content += "\n" + next_line
                end = re.search(r"(?<!\\)" + re.escape(quote), content)
            tail = content[end.end() :].strip()
            if tail and not tail.startswith("#"):
                return []
            value = content[: end.start()]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        records.append((name, value))
    return records


def _credential(name: str, value: str) -> str | None:
    if not credential_like(value) or is_public_supabase(value):
        return None
    if is_service_role(value):
        return value
    if not SENSITIVE_NAME.fullmatch(name):
        return None
    if name.upper().endswith("DATABASE_URL"):
        try:
            parsed = urlsplit(value)
            password = unquote(parsed.password or "")
            return password if parsed.hostname and credential_like(password) else None
        except ValueError:
            return None
    return value


def valid_git_head(text: str) -> bool:
    if re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", text):
        return True
    if not text.startswith("ref: refs/"):
        return False
    reference = text[5:]
    if (
        any(ord(char) <= 32 or ord(char) == 127 or char in "~^:?*[\\" for char in reference)
        or ".." in reference
        or "@{" in reference
        or reference.endswith(("/", "."))
    ):
        return False
    return all(
        part and not part.startswith(".") and not part.endswith(".lock")
        for part in reference.split("/")
    )


def check_exposure(page: RuntimePage, path: str) -> list[Finding]:
    if (
        page.status_code != 200
        or page.truncated
        or page.body_state != "available"
        or urlsplit(page.url).path != path
    ):
        return []
    text = page.text.strip()
    if (
        page.content_type in {"text/html", "application/xhtml+xml"}
        or re.search(r"<(?:!doctype|html|body)\b", text, re.I)
        or "\x00" in text
        or "\ufffd" in text
    ):
        return []
    if path == "/.git/HEAD" and valid_git_head(text):
        return [
            finding(
                "git-head",
                page.url,
                "Git HEAD resource exposed",
                "exposure",
                "The resource returned a valid Git HEAD signature. "
                "This confirms observed metadata, "
                "not that an entire repository can be downloaded; no extraction was attempted.",
                Severity.HIGH,
                Confidence.CONFIRMED,
                identities=page.identities,
                evidence="Valid Git HEAD signature; reference omitted.",
            )
        ]
    if path == "/.env":
        for name, value in environment_values(text):
            credential = _credential(name, value)
            if credential is not None:
                return [
                    finding(
                        "exposed-env",
                        page.url,
                        "Potentially sensitive environment file exposed",
                        "exposure",
                        "Environment assignments included a private secret-like value. Credential "
                        "validity and impact have not been tested.",
                        Severity.HIGH,
                        Confidence.LIKELY,
                        evidence=f"Sensitive value: {redact(credential)}",
                        identities=page.identities,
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
            and (isinstance(data.get("openapi"), str) or isinstance(data.get("swagger"), str))
        ):
            return [
                finding(
                    "api-schema",
                    page.url,
                    "Public API schema observed",
                    "exposure",
                    "An API specification is available. "
                    "This is informational and may be intentional.",
                    Severity.INFO,
                    Confidence.LIKELY,
                    identities=page.identities,
                )
            ]
    return []


def scan_exposure(client: RuntimeClient, *, seen: set[str] | None = None) -> list[Finding]:
    parsed = urlsplit(client.target_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    findings: list[Finding] = []
    complete = True
    for path in EXPOSURE_PATHS:
        if seen is not None and path in seen:
            continue
        page = client.request(base + path)
        if page is None:
            complete = False
            continue
        if (
            page.body_state != "available"
            or not 200 <= page.status_code < 500
            or urlsplit(page.url).path != path
        ):
            complete = False
        findings.extend(check_exposure(page, path))
    client.coverage.checks["exposure"] = "Completed" if complete else "Partial"
    if not complete:
        client.warn(
            "Some allowlisted resources could not be evaluated; exposure coverage is partial."
        )
    return findings
