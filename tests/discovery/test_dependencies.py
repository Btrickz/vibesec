from pathlib import Path

import pytest

from vibesec.discovery.dependencies import detect_package_manager, read_dependencies


@pytest.mark.parametrize(
    "filename, expected",
    [
        ("package-lock.json", "npm"),
        ("yarn.lock", "yarn"),
        ("pnpm-lock.yaml", "pnpm"),
        ("requirements.txt", "pip"),
        ("pyproject.toml", "pip"),
        ("package.json", "npm"),
    ],
)
def test_package_manager(tmp_path: Path, filename: str, expected: str) -> None:
    (tmp_path / filename).write_text("{}" if filename.endswith(".json") else "")
    assert detect_package_manager(tmp_path) == expected


def test_lockfile_precedence(tmp_path: Path) -> None:
    for name in ("pnpm-lock.yaml", "yarn.lock", "package-lock.json"):
        (tmp_path / name).touch()
    assert detect_package_manager(tmp_path) == "pnpm"


def test_declared_package_manager(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"packageManager": "yarn@4.0.0"}')
    assert detect_package_manager(tmp_path) == "yarn"


def test_requirements(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "# comment\nFastAPI[standard]>=0.100 # note\nmy_package==1.0\n"
        "my-package==2.0\n-r more.txt\n--index-url https://example.com\n"
    )
    assert read_dependencies(tmp_path) == {"fastapi": ">=0.100", "my-package": "==2.0"}


def test_js_dependency_sections_deduplicated(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"react":"^19"},"devDependencies":{"react":"*","typescript":"^5"}}'
    )
    assert read_dependencies(tmp_path) == {"react": "^19", "typescript": "^5"}
