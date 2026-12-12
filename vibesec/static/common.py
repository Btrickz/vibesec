"""Shared credential heuristics; never put raw source in a Finding."""

import base64
import json
import re
from collections.abc import Iterator
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.locations import active_locations, standalone_static_id
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity

ASSIGNMENT = re.compile(
    r"""["']?\b(?P<name>[A-Za-z_]\w*)["']?\s*[:=]\s*"""
    r"""(?:(?P<quote>["'])(?P<quoted>(?:\\.|(?!(?P=quote))[^\r\n])*)(?P=quote)"""
    r"|(?P<bare>[^\s,;#]+))"
)
SENSITIVE_NAME = re.compile(
    r"^(?:[A-Z][A-Z0-9]*_)*(?:PASSWORD|PASSWD|API_KEY|API_TOKEN|SECRET|SECRET_KEY|"
    r"PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|SERVICE_ROLE_KEY|DATABASE_URL)$",
    re.I,
)


def is_placeholder(value: str) -> bool:
    lower = value.strip().lower()
    lower = re.sub(r"^(?:gh[pousr]_|github_pat_|sk_(?:live|test)_|sb_secret_)", "", lower)
    return (
        not lower
        or lower
        in {
            "example",
            "changeme",
            "password",
            "secret",
            "test",
            "testing",
            "dummy",
            "placeholder",
            "change_me",
            "your_api_key_here",
            "your-secret",
            "your_value_here",
            "replace_me",
            "replace-this",
            "none",
            "null",
            "undefined",
            "true",
            "false",
        }
        or lower.startswith(
            (
                "process.env",
                "os.environ",
                "import.meta.env",
                "${",
            )
        )
        or bool(re.fullmatch(r"<(?:token|secret|password|api[_-]?key)>", lower))
        or bool(
            re.fullmatch(
                r"(?:your|replace)[_-](?:api[_-]?key|secret|password|token)(?:[_-]here)?", lower
            )
        )
        or bool(re.fullmatch(r"[x*._-]+", lower))
    )


def credential_like(value: str) -> bool:
    return len(value) >= 8 and not is_placeholder(value)


def redact(value: str) -> str:
    return f"{value[:4]}****{value[-4:]}" if len(value) >= 16 else "[redacted]"


def jwt_claims(value: str) -> dict[str, object]:
    """Decode claims for classification only; not authentication or validation."""
    parts = value.split(".")
    if len(parts) != 3 or len(parts[1]) > 16384:
        return {}
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return payload if isinstance(payload, dict) else {}
    except (ValueError, UnicodeError, RecursionError):
        return {}


def is_public_supabase(value: str) -> bool:
    claims = jwt_claims(value)
    return claims.get("role") == "anon" and claims.get("iss") == "supabase"


def is_service_role(value: str) -> bool:
    return (value.startswith("sb_secret_") and len(value) > 24 and credential_like(value)) or (
        jwt_claims(value).get("role") == "service_role"
    )


def code_lines(file: Path, text: str) -> Iterator[tuple[int, str]]:
    """Remove common comments/docstrings, preserving strings, columns and line numbers.

    This small lexer is deliberately not an AST parser; JS regex literals and
    complex template interpolation are not modeled.
    """
    slash_comments = file.suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    hash_comments = file.suffix.lower() in {
        ".py",
        ".sh",
        ".toml",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
    } or file.name.startswith(".env")
    block_end: str | None = None
    for number, line in enumerate(text.splitlines(), 1):
        result = list(line)
        quote: str | None = None
        index = 0
        while index < len(line):
            if block_end:
                end = line.find(block_end, index)
                stop = len(line) if end < 0 else end + len(block_end)
                result[index:stop] = " " * (stop - index)
                index = stop
                if end >= 0:
                    block_end = None
            elif quote:
                if line[index] == "\\":
                    index += 2
                elif line[index] == quote:
                    quote = None
                    index += 1
                else:
                    index += 1
            elif slash_comments and line.startswith("/*", index):
                block_end = "*/"
            elif file.suffix == ".py" and line[index : index + 3] in {'"""', "'''"}:
                block_end = line[index : index + 3]
                result[index : index + 3] = "   "
                index += 3
            elif (slash_comments and line.startswith("//", index)) or (
                hash_comments and line[index] == "#"
            ):
                result[index:] = " " * (len(line) - index)
                break
            elif line[index] in "\"'`":
                quote = line[index]
                index += 1
            else:
                index += 1
        yield number, "".join(result)


def make_finding(
    rule: str,
    file: Path,
    line: int | None,
    title: str,
    category: str,
    description: str,
    evidence: str | None = None,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.LIKELY,
    identifier: str = "",
) -> Finding:
    locations = active_locations()
    return Finding(
        id=(
            locations.static_id(rule, file, line, identifier)
            if locations is not None
            else standalone_static_id(rule, file, line, identifier)
        ),
        title=title,
        description=description,
        category=category,
        severity=severity,
        confidence=confidence,
        source="static",
        file=locations.alias(file) if locations is not None else file,
        line=line,
        evidence=evidence,
        remediation="Remove the sensitive value from source/client code, rotate it if exposed, "
        "and store it in server-side secret configuration.",
    )
