"""Credentials and layouts common in AI-built applications. All values are synthetic."""

import pytest

from vibesec.findings.confidence import Confidence
from vibesec.static.env_files import scan_env_files
from vibesec.static.frontend_exposure import scan_frontend_exposure
from vibesec.static.secrets import scan_secrets

BODY = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW3xY5zA7bC9d"
GOOGLE = "AIza" + BODY[:35]
PROVIDER_KEYS = [
    "sk-proj-" + BODY,
    "sk-proj-" + BODY + "-",
    "sk-svcacct-" + BODY,
    "sk-" + BODY,
    "sk-ant-api03-" + BODY,
    "sk-or-v1-" + BODY,
    "gsk_" + BODY,
    "xai-" + BODY,
    "hf_" + BODY,
    "r8_" + BODY,
    "pplx-" + BODY,
]


@pytest.mark.parametrize("key", PROVIDER_KEYS)
def test_provider_keys_found_under_any_name(tmp_path, key):
    (tmp_path / "app.ts").write_text(f'const anything = "{key}";')
    (finding,) = scan_secrets(tmp_path)
    assert finding.confidence is Confidence.LIKELY
    assert key not in repr(finding)


def test_google_key_is_only_potential(tmp_path):
    (tmp_path / "app.ts").write_text(f'const gemini = "{GOOGLE}";')
    (finding,) = scan_secrets(tmp_path)
    assert finding.confidence is Confidence.POTENTIAL


@pytest.mark.parametrize(
    "value",
    [
        "sk-proj-" + "x" * 40,
        "sk-ant-api03-" + "x" * 40,
        "sk-your-openai-api-key",
        "your_openai_api_key_here",
        "your-anthropic-api-key",
    ],
)
def test_provider_placeholders(tmp_path, value):
    (tmp_path / ".env.example").write_text(f"OPENAI_API_KEY={value}")
    assert scan_secrets(tmp_path) == []
    assert scan_env_files(tmp_path) == []


@pytest.mark.parametrize("name", ["apiKey", "openaiApiKey", "clientSecret", "dbPassword"])
def test_camel_case_names(tmp_path, name):
    (tmp_path / "app.ts").write_text(f'const c = {{ {name}: "n8Kz72VqR4pM9s" }};')
    assert len(scan_secrets(tmp_path)) == 1


@pytest.mark.parametrize(
    "line",
    [
        'confirmPassword: "Passwords do not match"',
        'newPassword: "Use at least 8 characters"',
        'resetPassword: "/auth/reset-password"',
        'accessToken: "access_token"',
        'apiKeyLabel: "n8Kz72VqR4pM9s"',
        'className="sk-fading-circle sk-circle-container-large"',
    ],
)
def test_ui_text_routes_and_storage_keys(tmp_path, line):
    (tmp_path / "form.ts").write_text(f'"use client";\n{line}')
    assert scan_secrets(tmp_path) == []
    assert scan_frontend_exposure(tmp_path) == []


@pytest.mark.parametrize("prefix", ["VITE", "EXPO_PUBLIC", "REACT_APP", "NUXT_PUBLIC"])
def test_public_build_prefixes(tmp_path, prefix):
    (tmp_path / "api.ts").write_text(f"const k = import.meta.env.{prefix}_OPENAI_API_KEY;")
    assert len(scan_frontend_exposure(tmp_path)) == 1


@pytest.mark.parametrize("name", ["VITE_SUPABASE_ANON_KEY", "VITE_FIREBASE_API_KEY"])
def test_public_by_design_names(tmp_path, name):
    (tmp_path / "App.vue").write_text(f"<script>const k = import.meta.env.{name}</script>")
    assert scan_frontend_exposure(tmp_path) == []


def test_firebase_web_config_is_public(tmp_path):
    (tmp_path / "firebase.client.ts").write_text(
        f'const config = {{\n  apiKey: "{GOOGLE}",\n  authDomain: "demo.firebaseapp.com",\n}};'
    )
    (tmp_path / ".env.example").write_text(f"VITE_FIREBASE_API_KEY={GOOGLE}")
    assert scan_secrets(tmp_path) == []
    assert scan_env_files(tmp_path) == []
    assert scan_frontend_exposure(tmp_path) == []


def test_firebase_exemption_does_not_cover_other_keys(tmp_path):
    (tmp_path / "firebase.ts").write_text(
        f'const config = {{ authDomain: "x" }};\nconst geminiKey = "{GOOGLE}";\n'
        f'const openai = {{ apiKey: "sk-proj-{BODY}" }};'
    )
    assert {finding.line for finding in scan_secrets(tmp_path)} == {2, 3}


@pytest.mark.parametrize("name", ["App.vue", "App.svelte", "index.html"])
def test_component_and_markup_files(tmp_path, name):
    (tmp_path / name).write_text(
        "<p>Don't use image/* here, see https://example.com</p>\n"
        f'<script>const apiKey = "sk-proj-{BODY}";</script>\n'
        f'<!-- const apiKey = "ghp_{BODY}" -->\n'
        f'// const apiKey = "ghp_{BODY}"\n'
    )
    (secret,) = scan_secrets(tmp_path)
    (exposed,) = scan_frontend_exposure(tmp_path)
    assert secret.line == exposed.line == 2


def test_block_comment_lookalike_in_markup_does_not_hide_later_lines(tmp_path):
    (tmp_path / "App.vue").write_text(
        f'<p>Accepts image/* files</p>\n<script>const k = "sk-proj-{BODY}"</script>'
    )
    assert len(scan_secrets(tmp_path)) == 1
