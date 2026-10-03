"""Obvious credential patterns, not a general-purpose secret scanner."""

import re
from collections.abc import Iterable
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.static.common import (
    ASSIGNMENT,
    SENSITIVE_NAME,
    code_lines,
    credential_like,
    is_placeholder,
    is_public_supabase,
    is_service_role,
    make_finding,
    redact,
)
from vibesec.utils.filesystem import iter_source_files

TOKEN = re.compile(
    r"\b(?:AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{30,}|sk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|sb_secret_[A-Za-z0-9_-]{16,})\b"
)
BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/-]{20,}=*)", re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")


def _line_secrets(file: Path, line: str) -> dict[str, tuple[int, Confidence]]:
    values: dict[str, tuple[int, Confidence]] = {}
    for match in TOKEN.finditer(line):
        value = match.group()
        suffix = re.sub(r"^(?:gh[pousr]_|github_pat_|sk_(?:live|test)_|sb_secret_)", "", value)
        if not is_placeholder(suffix):
            values[value] = (match.start(), Confidence.LIKELY)
    for match in BEARER.finditer(line):
        value = match.group(1)
        if credential_like(value) and not is_public_supabase(value):
            confidence = Confidence.LIKELY if is_service_role(value) else Confidence.POTENTIAL
            values.setdefault(value, (match.start(1), confidence))
    for match in JWT.finditer(line):
        if is_service_role(match.group()):
            values[match.group()] = (match.start(), Confidence.LIKELY)
    for match in ASSIGNMENT.finditer(line):
        if match.group("quoted") is None and not file.name.startswith(".env"):
            continue
        if not SENSITIVE_NAME.fullmatch(match.group("name")):
            continue
        value = match.group("quoted") if match.group("quoted") is not None else match.group("bare")
        # A bearer wrapper is source context, not part of the credential.
        bearer = BEARER.fullmatch(value)
        if bearer:
            value = bearer.group(1)
        # A stronger token rule already identified the credential inside this literal.
        if any(known in value for known in values):
            continue
        if credential_like(value) and not is_public_supabase(value):
            column = (
                match.start("quoted") if match.group("quoted") is not None else match.start("bare")
            )
            values.setdefault(value, (column, Confidence.POTENTIAL))
    return values


def scan_secrets(root: Path, *, sources: Iterable[tuple[Path, str]] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for file, text in iter_source_files(root) if sources is None else sources:
        for number, line in code_lines(file, text):
            if PRIVATE_KEY.search(line):
                findings.append(
                    make_finding(
                        "private-key",
                        file,
                        number,
                        "Potential private key in source",
                        "secrets",
                        "A private-key header is present; key validity was not checked.",
                        "Private key marker detected; contents redacted",
                    )
                )
            for value, (column, confidence) in _line_secrets(file, line).items():
                findings.append(
                    make_finding(
                        "hardcoded-secret",
                        file,
                        number,
                        "Potential hardcoded secret",
                        "secrets",
                        "A credential pattern or sensitive assignment was found; "
                        "validity is unknown.",
                        redact(value),
                        confidence=confidence,
                        identifier=f"column-{column}",
                    )
                )
    return findings
