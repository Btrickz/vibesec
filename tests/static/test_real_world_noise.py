"""Patterns that caused false alarms, or must keep alarming, in public projects."""

import base64
import json

import pytest

from vibesec.findings.severity import Severity
from vibesec.static.common import credential_like
from vibesec.static.env_files import scan_env_files
from vibesec.static.secrets import scan_secrets

REAL = "n8Kz72VqR4pM9sXa"


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.mark.parametrize(
    ("name", "line"),
    [
        ("supabase/config.toml", 'auth_token = "env(SUPABASE_AUTH_SMS_TWILIO_AUTH_TOKEN)"'),
        ("run.sh", 'SERVICE_ROLE_KEY="$(supabase status -o env)"'),
        ("run.sh", 'API_KEY="$OPENAI_API_KEY"'),
        ("ci.yml", 'PRIVATE_STRIPE_API_KEY: "fake_stripe_api_key"'),
        ("ci.yml", "META_APP_SECRET: 'ci-dummy-meta-secret'"),
        ("log.ts", 'console.log("SERVICE_ROLE_KEY:", Deno.env.get("X") ? "set" : "NOT SET");'),
        ("src/locales/de.json", '"password": "Passwort"'),
        ("messages/fr.json", '"password": "Mot de passe"'),
        ("form.tsx", "password: 'Choose a new password',"),
        ("form.tsx", "{ready ? 'Reset Password' : 'Create Password'}"),
        ("form.tsx", "autoComplete={x ? 'current-password' : 'new-password'}"),
        ("proof.ts", "secret: 'whsec_fixture'"),
        (".env.example", "CSRF_SECRET=your_32_byte_random_string"),
        (".env.example", "WACRM_API_KEY=wacrm_live_xxxxxxxxxxxxxxxxxxxx"),
    ],
)
def test_values_that_are_not_credentials(tmp_path, name, line):
    write(tmp_path, name, line)
    assert scan_secrets(tmp_path) == []
    assert scan_env_files(tmp_path) == []


@pytest.mark.parametrize(
    "value",
    [
        "test-" + REAL,
        "fakeRealPassword",
        "correct-horse-battery",
        "correct horse battery",
        "Reset Password 1",
        "$" + "aB3$xY9!kLm2",
    ],
)
def test_similar_values_are_still_reported(tmp_path, value):
    write(tmp_path, "config.ts", f'const PASSWORD = "{value}";')
    (finding,) = scan_secrets(tmp_path)
    assert finding.severity is Severity.HIGH


@pytest.mark.parametrize(
    "name",
    ["src/a.test.ts", "e2e/login.ts", "tests/config.py", "test_app.py", "pkg/app_test.dart.py"],
)
def test_generic_credentials_in_tests_are_low(tmp_path, name):
    write(tmp_path, name, f'PASSWORD = "{REAL}"')
    (finding,) = scan_secrets(tmp_path)
    expected = Severity.HIGH if name.endswith(".dart.py") else Severity.LOW
    assert finding.severity is expected


@pytest.mark.parametrize("name", ["src/a.test.ts", "src/locales/de.json"])
def test_known_key_formats_stay_high_everywhere(tmp_path, name):
    write(tmp_path, name, f'"password": "sk-proj-{REAL}{REAL}"')
    (finding,) = scan_secrets(tmp_path)
    assert finding.severity is Severity.HIGH


@pytest.mark.parametrize(("issuer", "count"), [("supabase-demo", 0), ("supabase", 1)])
def test_published_local_supabase_keys(tmp_path, issuer, count):
    claims = json.dumps({"iss": issuer, "role": "service_role"}).encode()
    payload = base64.urlsafe_b64encode(claims).decode().rstrip("=")
    write(tmp_path, "a.ts", f'const SERVICE_ROLE_KEY = "eyJhbGciOiJI.{payload}.c2lnbmF0dXJl";')
    assert len(scan_secrets(tmp_path)) == count


def test_private_key_header_is_not_interface_text():
    assert credential_like("-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----")
