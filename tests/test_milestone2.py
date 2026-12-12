import json
import os
import subprocess
import sys
from pathlib import Path

from tests.static.test_cleanup import jwt
from vibesec.core.scanner import scan


def test_vulnerable_nextjs_cli(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "*"}}))
    route = tmp_path / "app/api/users/[id]/route.ts"
    route.parent.mkdir(parents=True)
    route.touch()
    secret = "ghp_" + "Synthetic123" * 4
    (tmp_path / ".env.production").write_text(f"NEXT_PUBLIC_JWT_SECRET={secret}")
    context = scan(tmp_path)
    assert len(context.routes) == 1
    assert {f.category for f in context.findings} == {"secrets", "environment", "frontend-exposure"}
    result = subprocess.run(
        [sys.executable, "-m", "vibesec", "scan", str(tmp_path)],
        capture_output=True,
        text=True,
        env={**os.environ, "NO_COLOR": "1"},
    )
    assert result.returncode == 0
    assert "Security Findings" in result.stdout
    assert "Routes:" in result.stdout
    assert secret not in result.stdout + result.stderr
    assert secret not in repr(context.findings)


def test_parser_errors_do_not_leak_secrets(tmp_path: Path) -> None:
    secret = "syntheticSensitiveValue12345"
    (tmp_path / "pyproject.toml").write_text(f"{secret} = [broken")
    result = subprocess.run(
        [sys.executable, "-m", "vibesec", "scan", str(tmp_path)], capture_output=True, text=True
    )
    assert result.returncode == 1
    assert secret not in result.stdout + result.stderr


def test_cli_public_and_service_role_fixture(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "*"}}))
    public = jwt("anon")
    service = jwt("service_role")
    (tmp_path / "public.client.ts").write_text(
        '"use client";\nconst url = process.env.NEXT_PUBLIC_SUPABASE_URL;\n'
        "const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;\n"
        f'const auth = "Bearer {public}";'
    )
    (tmp_path / "private.client.ts").write_text(f'"use client";\nconst API_KEY = "{service}";')
    location_map = tmp_path / "locations.json"
    context = scan(tmp_path, location_map=location_map)
    # Pattern and assignment matches collapse; hardcoding and client exposure remain distinct.
    assert len(context.findings) == 2
    assert {f.category for f in context.findings} == {"secrets", "frontend-exposure"}
    locations = json.loads(location_map.read_text())["files"]
    assert all(locations[f.file.as_posix()] == "private.client.ts" for f in context.findings)
    result = subprocess.run(
        [sys.executable, "-m", "vibesec", "scan", str(tmp_path)], capture_output=True, text=True
    )
    assert result.returncode == 0
    assert "High: 2" in result.stdout
    assert public not in result.stdout + result.stderr
    assert service not in result.stdout + result.stderr
    assert public not in repr(context.findings)
    assert service not in repr(context.findings)
