from collections.abc import Mapping
from pathlib import Path


def detect_framework(project_path: Path, dependencies: Mapping[str, str]) -> str | None:
    names = {name.lower() for name in dependencies}
    if "next" in names or any(
        (project_path / name).is_file()
        for name in ("next.config.js", "next.config.mjs", "next.config.ts")
    ):
        return "Next.js"
    for dependency, framework in (
        ("react", "React"),
        ("express", "Express"),
        ("fastapi", "FastAPI"),
        ("django", "Django"),
    ):
        if dependency in names:
            return framework
    if (project_path / "manage.py").is_file():
        return "Django"
    return None
