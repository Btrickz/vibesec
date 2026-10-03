from pathlib import Path

import pytest

from vibesec.discovery.routes import discover_routes


@pytest.mark.parametrize(
    "filename, expected, parameters",
    [
        ("app/api/users/route.ts", "/api/users", ()),
        ("app/api/users/[id]/route.ts", "/api/users/:id", ("id",)),
        ("app/api/admin/users/route.ts", "/api/admin/users", ()),
        ("pages/api/users.ts", "/api/users", ()),
        ("pages/api/users/[id].ts", "/api/users/:id", ("id",)),
        ("src/pages/api/index.ts", "/api", ()),
        ("src/app/api/[...slug]/route.js", "/api/:slug", ("slug",)),
    ],
)
def test_routes(tmp_path: Path, filename: str, expected: str, parameters: tuple[str, ...]) -> None:
    file = tmp_path / filename
    file.parent.mkdir(parents=True)
    file.touch()
    (route,) = discover_routes(tmp_path)
    assert route.path == expected
    assert route.dynamic_parameters == parameters
    assert route.file == Path(filename)


def test_non_routes(tmp_path: Path) -> None:
    for filename in (
        "app/api/users/page.tsx",
        "pages/api/types.d.ts",
        "node_modules/pages/api/a.ts",
    ):
        file = tmp_path / filename
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
    assert discover_routes(tmp_path) == []


def test_duplicate_routes_and_app_groups(tmp_path: Path) -> None:
    for name in (
        "app/(group)/api/users/[id]/route.ts",
        "app/api/users/[id]/route.ts",
        "src/pages/api/users/[id].ts",
    ):
        file = tmp_path / name
        file.parent.mkdir(parents=True)
        file.touch()
    (route,) = discover_routes(tmp_path)
    assert route.path == "/api/users/:id"
    assert route.dynamic_parameters == ("id",)


def test_pages_router_preserves_parentheses(tmp_path: Path) -> None:
    file = tmp_path / "pages/api/(group)/users.ts"
    file.parent.mkdir(parents=True)
    file.touch()
    (route,) = discover_routes(tmp_path)
    assert route.path == "/api/(group)/users"
