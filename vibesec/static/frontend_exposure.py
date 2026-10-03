"""Client-bound secret references and public environment configuration."""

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
    is_public_supabase,
    is_service_role,
    make_finding,
)
from vibesec.static.secrets import JWT, TOKEN
from vibesec.utils.filesystem import iter_source_files

PUBLIC = re.compile(r"\bNEXT_PUBLIC_[A-Z0-9_]+\b")
ENV_REFERENCE = re.compile(r"\bprocess\.env(?:\.([A-Za-z_]\w*)|\[['\"](\w+)['\"]\])")
SAFE_PUBLIC = {"NEXT_PUBLIC_SUPABASE_URL", "NEXT_PUBLIC_SUPABASE_ANON_KEY"}
CLIENT_DIRECTIVE = re.compile(r"""^\s*["']use client["'](?:\s*;|\s*$)""", re.M)


def scan_frontend_exposure(
    root: Path,
    *,
    sources: Iterable[tuple[Path, str]] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for file, text in iter_source_files(root) if sources is None else sources:
        lines = list(code_lines(file, text))
        client = file.suffix in {".js", ".jsx", ".ts", ".tsx"} and (
            any(CLIENT_DIRECTIVE.search(line) for _, line in lines)
            or "components" in file.parts
            or "public" in file.parts
            or ".client." in file.name
        )
        for number, line in lines:
            public_names = PUBLIC.findall(line)
            sensitive_public = any(
                name not in SAFE_PUBLIC and SENSITIVE_NAME.fullmatch(name) for name in public_names
            )
            private_reference = client and (
                any(
                    (first or second) not in SAFE_PUBLIC
                    and SENSITIVE_NAME.fullmatch(first or second)
                    for first, second in ENV_REFERENCE.findall(line)
                )
                or bool(re.search(r"\b(?:SUPABASE_)?SERVICE_ROLE_KEY\b", line))
            )
            service_value = (client or bool(public_names)) and any(
                is_service_role(match.group())
                for pattern in (JWT, TOKEN)
                for match in pattern.finditer(line)
            )
            client_assignment = client and any(
                SENSITIVE_NAME.fullmatch(match.group("name"))
                and match.group("quoted") is not None
                and credential_like(match.group("quoted"))
                and not is_public_supabase(match.group("quoted"))
                for match in ASSIGNMENT.finditer(line)
            )
            if sensitive_public or private_reference or service_value or client_assignment:
                findings.append(
                    make_finding(
                        "frontend-secret",
                        file,
                        number,
                        "Potential frontend secret exposure",
                        "frontend-exposure",
                        "Sensitive public configuration or a secret reference in likely client "
                        "code was found. Static heuristics do not prove browser exposure.",
                        "Sensitive client configuration detected; source values redacted",
                        confidence=Confidence.LIKELY if service_value else Confidence.POTENTIAL,
                    )
                )
    return findings
