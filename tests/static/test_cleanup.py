import base64
import json
from pathlib import Path

import pytest

from vibesec.findings.confidence import Confidence
from vibesec.findings.severity import Severity
from vibesec.static.env_files import scan_env_files
from vibesec.static.frontend_exposure import scan_frontend_exposure
from vibesec.static.secrets import scan_secrets


def jwt(role: str, issuer: str = "supabase") -> str:
    data = json.dumps({"role": role, "iss": issuer}).encode()
    payload = base64.urlsafe_b64encode(data).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.syntheticSignature987654"


@pytest.mark.parametrize(
    "value",
    [
        "example",
        "test",
        "testing",
        "dummy",
        "placeholder",
        "changeme",
        "change_me",
        "your_api_key_here",
        "your-secret",
        "replace_me",
        "replace-this",
        "<token>",
        "<secret>",
        "<password>",
        "xxxx",
        "xxxxx",
    ],
)
def test_placeholders(tmp_path: Path, value: str) -> None:
    (tmp_path / ".env.example").write_text(f'API_KEY="{value}"')
    assert scan_secrets(tmp_path) == []
    assert scan_env_files(tmp_path) == []


@pytest.mark.parametrize(
    "value", ["example9vRqT72!", "your-secret-9vRqT72!", "placeholder9vRqT72!"]
)
def test_real_values_with_placeholder_prefixes(tmp_path: Path, value: str) -> None:
    (tmp_path / "config.py").write_text(f'PASSWORD="{value}"')
    assert scan_secrets(tmp_path)


@pytest.mark.parametrize("name", ["PASSWORD_LABEL", "SECRET_KEY_HELP", "PASSWORD_HINT", "MYSECRET"])
def test_ui_labels(tmp_path: Path, name: str) -> None:
    (tmp_path / "client.ts").write_text(f'"use client";\nconst {name}="Enter your password";')
    assert scan_secrets(tmp_path) == []
    assert scan_frontend_exposure(tmp_path) == []


@pytest.mark.parametrize(
    "name",
    [
        "PASSWORD",
        "DB_PASSWORD",
        "DATABASE_PASSWORD",
        "API_KEY",
        "SECRET_KEY",
        "JWT_SECRET",
        "PRIVATE_KEY",
        "ACCESS_TOKEN",
        "AUTH_TOKEN",
        "SERVICE_ROLE_KEY",
        "SUPABASE_SERVICE_ROLE_KEY",
    ],
)
def test_stored_secret_names(tmp_path: Path, name: str) -> None:
    secret = "n8Kz72VqR4pM9s!"
    (tmp_path / "config.py").write_text(f'{name}="{secret}"')
    findings = scan_secrets(tmp_path)
    assert len(findings) == 1
    assert secret not in repr(findings)


@pytest.mark.parametrize("prefix", ["ghp_", "sk_live_", "sk_test_"])
def test_prefixed_tokens(tmp_path: Path, prefix: str) -> None:
    secret = prefix + "n8Kz72VqR4pM9sXa6TcU1eFg"
    (tmp_path / "config.ts").write_text(f'const API_KEY = "{secret}";')
    findings = scan_secrets(tmp_path)
    assert len(findings) == 1
    assert secret not in repr(findings)


def test_embedded_token_not_reported_again_as_assignment(tmp_path: Path) -> None:
    secret = "ghp_n8Kz72VqR4pM9sXa6TcU1eFg"
    (tmp_path / "config.ts").write_text(f'const API_KEY = "{secret} descriptive suffix";')
    (finding,) = scan_secrets(tmp_path)
    assert finding.evidence == "ghp_****1eFg"
    assert secret not in repr(finding)


def test_comment_characters_inside_value_are_preserved(tmp_path: Path) -> None:
    secret = "n8Kz#72Vq//R4pM9sXa"
    (tmp_path / "config.ts").write_text(f'const PASSWORD = "{secret}"; // example comment')
    (finding,) = scan_secrets(tmp_path)
    assert finding.evidence == "n8Kz****9sXa"


def test_pattern_placeholder(tmp_path: Path) -> None:
    (tmp_path / "config.ts").write_text('const API_KEY = "ghp_' + "x" * 36 + '";')
    assert scan_secrets(tmp_path) == []


@pytest.mark.parametrize(
    "file, content",
    [
        ("app.ts", '// NEXT_PUBLIC_JWT_SECRET="n8Kz72VqR4pM9sXa"'),
        ("app.ts", '/*\n"use client";\nNEXT_PUBLIC_JWT_SECRET="n8Kz72VqR4pM9sXa"\n*/'),
        ("app.py", '# PASSWORD="n8Kz72VqR4pM9sXa"'),
        ("app.py", '"""\nPASSWORD="n8Kz72VqR4pM9sXa"\n"""'),
        (".env.example", '# JWT_SECRET="n8Kz72VqR4pM9sXa"'),
    ],
)
def test_comments_and_docstrings(tmp_path: Path, file: str, content: str) -> None:
    (tmp_path / file).write_text(content)
    assert scan_secrets(tmp_path) == []
    assert scan_frontend_exposure(tmp_path) == []
    assert scan_env_files(tmp_path) == []


def test_anon_bearer(tmp_path: Path) -> None:
    (tmp_path / "client.ts").write_text(
        '"use client";\n' + f'const Authorization = "Bearer {jwt("anon")}";'
    )
    assert scan_secrets(tmp_path) == []
    assert scan_frontend_exposure(tmp_path) == []


def test_anon_from_unknown_issuer_not_exempt(tmp_path: Path) -> None:
    (tmp_path / "client.ts").write_text(f'const auth = "Bearer {jwt("anon", "other")}";')
    (finding,) = scan_secrets(tmp_path)
    assert finding.confidence is Confidence.POTENTIAL


def test_service_role_bearer(tmp_path: Path) -> None:
    secret = jwt("service_role")
    (tmp_path / "client.ts").write_text(f'"use client";\nconst auth = "Bearer {secret}";')
    secret_findings = scan_secrets(tmp_path)
    assert len(secret_findings) == 1
    assert secret_findings[0].confidence is Confidence.LIKELY
    (frontend,) = scan_frontend_exposure(tmp_path)
    assert frontend.confidence is Confidence.LIKELY
    assert secret not in repr(secret_findings) + repr(frontend)


def test_env_presence_is_informational(tmp_path: Path) -> None:
    (tmp_path / ".env").touch()
    (finding,) = scan_env_files(tmp_path)
    assert finding.severity is Severity.INFO
    assert finding.confidence is Confidence.POTENTIAL
    assert "present" in finding.title
    assert "NOT verified" in finding.description
    assert "tracked by Git or publicly exposed" in finding.description


def test_same_line_environment_ids(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        'API_KEY="oneRealSecret987"; AUTH_TOKEN="twoRealSecret654"'
    )
    findings = scan_env_files(tmp_path)
    assert len(findings) == 2
    assert len({f.id for f in findings}) == 2
    assert findings == scan_env_files(tmp_path)


def test_quoted_value_redaction(tmp_path: Path) -> None:
    secret = "n8Kz72'VqR4pM9sXa"
    (tmp_path / "config.py").write_text(f'PASSWORD="{secret}" # explanatory comment')
    (finding,) = scan_secrets(tmp_path)
    assert finding.evidence == "n8Kz****9sXa"
    assert secret not in repr(finding)
    assert "comment" not in finding.evidence


@pytest.mark.parametrize("name", ["NEXT_PUBLIC_SUPABASE_URL", "NEXT_PUBLIC_SUPABASE_ANON_KEY"])
def test_safe_public_reference(tmp_path: Path, name: str) -> None:
    (tmp_path / "client.ts").write_text(f'"use client";\nconst value = process.env.{name};')
    assert scan_frontend_exposure(tmp_path) == []


@pytest.mark.parametrize(
    "name",
    [
        "NEXT_PUBLIC_JWT_SECRET",
        "NEXT_PUBLIC_DB_PASSWORD",
        "NEXT_PUBLIC_DATABASE_PASSWORD",
        "NEXT_PUBLIC_PRIVATE_KEY",
        "NEXT_PUBLIC_STRIPE_SECRET_KEY",
        "NEXT_PUBLIC_SERVICE_ROLE_KEY",
        "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY",
    ],
)
def test_sensitive_public_references(tmp_path: Path, name: str) -> None:
    (tmp_path / "client.ts").write_text(f'"use client";\nconst value = process.env.{name};')
    (finding,) = scan_frontend_exposure(tmp_path)
    assert finding.confidence is Confidence.POTENTIAL
    assert "do not prove browser exposure" in finding.description
