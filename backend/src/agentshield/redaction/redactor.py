"""Deterministic sensitive-data redaction prior to audit logging or telemetry export."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from typing import Any

SENSITIVE_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "apikey",
        "token",
        "authorization",
        "auth",
        "private_key",
        "access_key",
        "client_secret",
        "refresh_token",
        "access_token",
        "ssn",
        "social_security",
        "credit_card",
        "card_number",
        "cvv",
        "bearer",
        "cookie",
        "set-cookie",
        "pepper",
    }
)

VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AGENTSHIELD_KEY", re.compile(r"(?<![A-Za-z0-9])ags_(?:live|test)_[A-Za-z0-9_-]{8,}\b")),
    ("OPENAI_KEY", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}\b")),
    ("RESEND_KEY", re.compile(r"(?<![A-Za-z0-9])re_[A-Za-z0-9_]{16,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    (
        "PRIVATE_KEY_BLOCK",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
)


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    if normalized in SENSITIVE_KEY_TOKENS:
        return True
    return any(token in normalized for token in SENSITIVE_KEY_TOKENS)


class RedactionPipeline:
    """Scrubs registered secrets, sensitive field names, and secret/PII value patterns."""

    def __init__(self, runtime_secrets: Iterable[str] | None = None) -> None:
        self._secret_set: set[str] = {
            s for s in (runtime_secrets or ()) if isinstance(s, str) and len(s) >= 8
        }
        self._runtime_secrets: tuple[str, ...] = tuple(
            sorted(self._secret_set, key=len, reverse=True)
        )

    def register_secret(self, secret: str) -> None:
        """Register an additional runtime secret for exact-match scrubbing."""
        if isinstance(secret, str) and len(secret) >= 8 and secret not in self._secret_set:
            self._secret_set.add(secret)
            self._runtime_secrets = tuple(sorted(self._secret_set, key=len, reverse=True))

    def redact_string(self, text: str) -> str:
        result = text
        for secret in self._runtime_secrets:
            if secret in result:
                tag = f"[REDACTED:RUNTIME_SECRET:sha256={_short_hash(secret)}]"
                result = result.replace(secret, tag)

        for label, pattern in VALUE_PATTERNS:
            def _replace(match: re.Match[str], lbl: str = label) -> str:
                return f"[REDACTED:{lbl}:sha256={_short_hash(match.group(0))}]"

            result = pattern.sub(_replace, result)
        return result

    def redact_value(self, value: Any, *, key_name: str | None = None) -> Any:
        """Recursively redact a JSON-compatible data structure while preserving forensic hashes."""
        if key_name is not None and _is_sensitive_key(key_name):
            raw_repr = str(value)
            return f"[REDACTED:SENSITIVE_FIELD:sha256={_short_hash(raw_repr)}]"

        if isinstance(value, str):
            return self.redact_string(value)

        if isinstance(value, list):
            return [self.redact_value(item) for item in value]

        if isinstance(value, tuple):
            return [self.redact_value(item) for item in value]

        if isinstance(value, dict):
            return {
                str(k): self.redact_value(v, key_name=str(k))
                for k, v in value.items()
            }

        return value
