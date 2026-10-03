import base64
import json
from pathlib import Path

import pytest

from vibesec.static.frontend_exposure import scan_frontend_exposure
from vibesec.static.secrets import scan_secrets


def jwt(role: str) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.syntheticSignature12345"


@pytest.mark.parametrize(
    "name",
    [
        "NEXT_PUBLIC_JWT_SECRET",
        "NEXT_PUBLIC_DATABASE_PASSWORD",
        "NEXT_PUBLIC_STRIPE_SECRET_KEY",
        "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
    ],
)
def test_public_secret(tmp_path: Path, name: str) -> None:
    (tmp_path / ".env").write_text(f"{name}=your_value_here")
    assert scan_frontend_exposure(tmp_path)


def test_service_role(tmp_path: Path) -> None:
    token = jwt("service_role")
    (tmp_path / "client.ts").write_text(f'"use client";\nconst key = "{token}";')
    findings = scan_frontend_exposure(tmp_path)
    assert len(findings) == 1
    assert token not in repr(findings)


def test_safe_public_supabase(tmp_path: Path) -> None:
    (tmp_path / "client.ts").write_text(
        '"use client";\nconst url = process.env.NEXT_PUBLIC_SUPABASE_URL;\n'
        "const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;\n"
        f'const anon = "{jwt("anon")}";\n'
    )
    assert scan_frontend_exposure(tmp_path) == []
    assert scan_secrets(tmp_path) == []


def test_server_secret_in_client(tmp_path: Path) -> None:
    (tmp_path / "client.tsx").write_text("'use client';\nconst key = process.env.SECRET_KEY;")
    assert scan_frontend_exposure(tmp_path)


def test_service_key_disguised_as_public(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(f"NEXT_PUBLIC_SUPABASE_ANON_KEY={jwt('service_role')}")
    assert scan_frontend_exposure(tmp_path)


def test_client_literal_secret(tmp_path: Path) -> None:
    (tmp_path / "client.ts").write_text('"use client"; const password = "complexPassword987!";')
    assert scan_frontend_exposure(tmp_path)


def test_safe_public_does_not_hide_private_reference(tmp_path: Path) -> None:
    (tmp_path / "client.ts").write_text(
        '"use client";\nconst pair = [process.env.NEXT_PUBLIC_SUPABASE_URL, '
        "process.env.SECRET_KEY];"
    )
    assert scan_frontend_exposure(tmp_path)
