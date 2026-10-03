import json
from pathlib import Path

import pytest

from vibesec.core.scanner import scan
from vibesec.discovery.frameworks import detect_framework


def test_nextjs_typescript_project(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"next": "^15", "react": "^19"},
                "devDependencies": {"typescript": "^5"},
            }
        )
    )
    (tmp_path / "package-lock.json").write_text("{}")
    (tmp_path / "page.tsx").write_text("export default function Page() {}")
    context = scan(tmp_path)
    assert (context.language, context.framework, context.package_manager) == (
        "TypeScript",
        "Next.js",
        "npm",
    )
    assert len(context.dependencies) == 3


def test_python_fastapi_project(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\ndependencies = ["FastAPI>=0.100", "uvicorn"]\n'
    )
    context = scan(tmp_path)
    assert (context.language, context.framework, context.package_manager) == (
        "Python",
        "FastAPI",
        "pip",
    )
    assert context.dependencies == {"fastapi": ">=0.100", "uvicorn": "*"}


@pytest.mark.parametrize("filename", ["next.config.js", "next.config.mjs", "next.config.ts"])
def test_next_config(tmp_path: Path, filename: str) -> None:
    (tmp_path / filename).touch()
    assert detect_framework(tmp_path, {}) == "Next.js"


@pytest.mark.parametrize(
    "dependency, expected",
    [
        ("react", "React"),
        ("express", "Express"),
        ("django", "Django"),
    ],
)
def test_dependency_framework(tmp_path: Path, dependency: str, expected: str) -> None:
    assert detect_framework(tmp_path, {dependency: "*"}) == expected


def test_manage_py(tmp_path: Path) -> None:
    (tmp_path / "manage.py").touch()
    assert scan(tmp_path).framework == "Django"


def test_ignores_dependency_and_environment_sources(tmp_path: Path) -> None:
    (tmp_path / "app.js").touch()
    for directory in ("node_modules", ".venv"):
        folder = tmp_path / directory
        folder.mkdir()
        for index in range(3):
            (folder / f"ignored{index}.py").touch()
    assert scan(tmp_path).language == "JavaScript"
