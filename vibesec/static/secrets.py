"""Obvious credential patterns, not a general-purpose secret scanner."""

import re
from collections.abc import Iterable
from pathlib import Path

from vibesec.findings.confidence import Confidence
from vibesec.findings.models import Finding
from vibesec.findings.severity import Severity
from vibesec.static.common import (
    ASSIGNMENT,
    SENSITIVE_NAME,
    code_lines,
    credential_like,
    is_firebase_web_key,
    is_placeholder,
    is_public_supabase,
    is_service_role,
    is_test_path,
    is_translation,
    make_finding,
    redact,
    sensitive_assignment,
)
from vibesec.utils.filesystem import iter_source_files
from vibesec.utils.patterns import TOKEN, TOKEN_PREFIX

BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/-]{20,}=*)", re.I)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")


def _line_secrets(file: Path, line: str, text: str) -> dict[str, tuple[int, Confidence]]:
    values: dict[str, tuple[int, Confidence]] = {}
    public = set()
    for match in ASSIGNMENT.finditer(line):
        value = match.group("quoted") or match.group("bare") or ""
        if is_firebase_web_key(match.group("name"), value, text):
            public.add(value)
    for match in TOKEN.finditer(line):
        value = match.group()
        if value in public:
            continue
        if not is_placeholder(TOKEN_PREFIX.sub("", value)):
            # Google uses one format for private and intentionally public browser keys.
            google = value.startswith("AIza")
            values[value] = (
                match.start(),
                Confidence.POTENTIAL if google else Confidence.LIKELY,
            )
    for match in BEARER.finditer(line):
        value = match.group(1)
        if credential_like(value) and not is_public_supabase(value):
            confidence = Confidence.LIKELY if is_service_role(value) else Confidence.POTENTIAL
            values.setdefault(value, (match.start(1), confidence))
    for match in JWT.finditer(line):
        if is_service_role(match.group()):
            values[match.group()] = (match.start(), Confidence.LIKELY)
    if is_translation(file):
        return values
    for match in ASSIGNMENT.finditer(line):
        if match.group("quoted") is None and not file.name.startswith(".env"):
            continue
        name = match.group("name")
        quoted = match.group("quoted")
        value = quoted if quoted is not None else match.group("bare")
        if value in public or not (
            SENSITIVE_NAME.fullmatch(name) or sensitive_assignment(name, value)
        ):
            continue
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
            for value, (column, confidence) in _line_secrets(file, line, text).items():
                # Test credentials are usually invented; known key formats stay HIGH.
                test_value = is_test_path(file) and confidence is Confidence.POTENTIAL
                findings.append(
                    make_finding(
                        "hardcoded-secret",
                        file,
                        number,
                        "Potential hardcoded secret",
                        "secrets",
                        "A credential pattern or sensitive assignment was found; "
                        "validity is unknown."
                        + (" It is in test code, so it may be invented." if test_value else ""),
                        redact(value),
                        severity=Severity.LOW if test_value else Severity.HIGH,
                        confidence=confidence,
                        identifier=f"column-{column}",
                    )
                )
    return findings
