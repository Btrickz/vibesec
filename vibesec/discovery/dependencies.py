import re
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from vibesec.utils.filesystem import read_json, read_source_text, read_toml


def _add_requirement(dependencies: dict[str, str], declaration: str) -> None:
    try:
        requirement = Requirement(declaration)
    except InvalidRequirement:
        return  # Includes, pip options, and bare paths/URLs are outside Milestone 1.
    dependencies[str(canonicalize_name(requirement.name))] = (
        requirement.url or str(requirement.specifier) or "*"
    )


def read_dependencies(project_path: Path) -> dict[str, str]:
    """Collect direct JS dependencies and standard Python requirement declarations."""
    dependencies: dict[str, str] = {}
    package = read_json(project_path / "package.json")
    for section in ("devDependencies", "peerDependencies", "optionalDependencies", "dependencies"):
        entries = package.get(section, {})
        if not isinstance(entries, dict) or not all(
            isinstance(value, str) for value in entries.values()
        ):
            raise ValueError(f"package.json {section} must map names to strings")
        dependencies.update(entries)

    project = read_toml(project_path / "pyproject.toml").get("project", {})
    if not isinstance(project, dict):
        raise ValueError("pyproject.toml project must be a table")
    declarations = project.get("dependencies", [])
    if not isinstance(declarations, list) or not all(isinstance(x, str) for x in declarations):
        raise ValueError("pyproject.toml project.dependencies must be an array of strings")
    for declaration in declarations:
        _add_requirement(dependencies, declaration)
    requirements = project_path / "requirements.txt"
    if requirements.is_file():
        for line in (read_source_text(requirements) or "").splitlines():
            declaration = re.split(r"\s+#", line, maxsplit=1)[0].strip()
            if declaration and not declaration.startswith(("#", "-")):
                _add_requirement(dependencies, declaration)
    return dependencies


def detect_package_manager(project_path: Path) -> str | None:
    """Prefer JS lockfiles, then package.json, then Python dependency manifests."""
    for filename, manager in (
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("package-lock.json", "npm"),
    ):
        if (project_path / filename).is_file():
            return manager
    package = read_json(project_path / "package.json")
    declared = package.get("packageManager", "")
    if isinstance(declared, str) and declared.split("@", 1)[0] in {"npm", "yarn", "pnpm"}:
        return declared.split("@", 1)[0]
    if (project_path / "package.json").is_file():
        return "npm"
    if any((project_path / name).is_file() for name in ("requirements.txt", "pyproject.toml")):
        return "pip"
    return None
