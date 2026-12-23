"""Environment file presence and sensitive assignments (not Git tracking checks)."""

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
    is_public_supabase,
    make_finding,
    redact,
)
from vibesec.utils.filesystem import iter_source_files


def scan_env_files(
    root: Path, *, sources: Iterable[tuple[Path, str]] | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    for file, text in iter_source_files(root, env_only=True) if sources is None else sources:
        if file.name != ".env" and not file.name.startswith(".env."):
            continue
        if not file.name.endswith((".example", ".sample", ".template")):
            findings.append(
                make_finding(
                    "env-file",
                    file,
                    None,
                    "Potentially sensitive environment file present",
                    "environment",
                    "An environment file exists in the scanned project directory. "
                    "VibeSec has NOT verified whether it is tracked by Git or publicly exposed.",
                    severity=Severity.INFO,
                    confidence=Confidence.POTENTIAL,
                )
            )
        for number, line in code_lines(file, text):
            for match in ASSIGNMENT.finditer(line):
                value = (
                    match.group("quoted")
                    if match.group("quoted") is not None
                    else match.group("bare")
                )
                if (
                    SENSITIVE_NAME.fullmatch(match.group("name"))
                    and credential_like(value)
                    and not is_public_supabase(value)
                    and not is_firebase_web_key(match.group("name"), value, text)
                ):
                    findings.append(
                        make_finding(
                            "env-secret",
                            file,
                            number,
                            "Potential secret in environment file",
                            "environment",
                            "A sensitive environment variable contains a non-placeholder value.",
                            redact(value),
                            confidence=Confidence.POTENTIAL,
                            identifier=f"column-{match.start()}",
                        )
                    )
    return findings
