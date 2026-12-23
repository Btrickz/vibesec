"""Recognizable credential formats shared by checks and report privacy."""

import re

TOKEN = re.compile(
    r"\b(?:"
    r"(?:AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{30,}|sk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|sb_secret_[A-Za-z0-9_-]{16,})\b"
    # AI providers: OpenAI, Anthropic, OpenRouter, Google, Groq, xAI, Hugging Face,
    # Replicate, Perplexity. Keys may end in "-", so \b cannot close them.
    r"|(?:sk-(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Za-z0-9]{32,}"
    r"|sk-[A-Za-z0-9]{32,}|AIza[A-Za-z0-9_-]{35}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}"
    r"|hf_[A-Za-z0-9]{30,}|r8_[A-Za-z0-9]{30,}|pplx-[A-Za-z0-9]{40,})(?![A-Za-z0-9_-])"
    r")"
)
# Provider prefixes, removed before judging whether the rest is a placeholder.
TOKEN_PREFIX = re.compile(
    r"^(?:gh[pousr]_|github_pat_|sk_(?:live|test)_|sb_secret_"
    r"|sk-(?:proj-|svcacct-|admin-|ant-(?:api\d+-)?|or-v1-)?|gsk_|xai-|hf_|r8_|pplx-)",
    re.I,
)
