from dataclasses import replace
from pathlib import Path

from vibesec.findings.deduplication import deduplicate_findings
from vibesec.static.common import make_finding


def test_exact_duplicates() -> None:
    finding = make_finding("rule", Path("app.ts"), 1, "Title", "secrets", "Description")
    assert deduplicate_findings([finding, finding, replace(finding)]) == [finding]


def test_distinct_risks_and_locations_preserved() -> None:
    finding = make_finding("rule", Path("app.ts"), 1, "Title", "secrets", "Description")
    others = [
        replace(finding, category="frontend-exposure"),
        replace(finding, line=2),
        replace(finding, id="another-rule:column-99"),
    ]
    assert deduplicate_findings([finding, *others]) == [finding, *others]
