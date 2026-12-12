"""Collapse exact duplicate findings while retaining distinct risks and locations."""

from collections.abc import Iterable

from vibesec.findings.models import Finding


def deduplicate_findings(findings: Iterable[Finding]) -> list[Finding]:
    # Frozen Finding objects include safe rule/location IDs and all report fields.
    # Do not correlate by redacted evidence: different secrets can redact identically.
    unique: dict[Finding | str, Finding] = {}
    for finding in findings:
        # Runtime IDs encode scope and policy; retain the first sanitized example.
        key = finding.id if finding.source == "runtime" else finding
        unique.setdefault(key, finding)
    return list(unique.values())
