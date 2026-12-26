"""Control-plane Credential Broker injecting least-privilege tool credentials at execution time.

Security invariants:
- Credentials live strictly inside the trusted Control Plane and are NEVER placed
  in LLM prompts, agent memory, or raw error messages.
- Every registered credential value (plus parsed URL password components) is
  automatically registered with RedactionPipeline so accidental tool output leakage
  is scrubbed before leaving the gateway or hitting audit_logs.
- A tool may only check out scopes explicitly declared in its allowed_scopes tuple;
  unknown or undeclared scopes fail closed with CredentialScopeError.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from pydantic import SecretStr

from agentshield.config.settings import Settings
from agentshield.redaction.redactor import RedactionPipeline


class CredentialScopeError(Exception):
    """Raised fail-closed when a tool requests an unauthorized or unknown credential scope."""


class CredentialBroker:
    """In-process control-plane broker managing named least-privilege secret scopes."""

    def __init__(self, *, redactor: RedactionPipeline) -> None:
        self._redactor = redactor
        self._scopes: dict[str, dict[str, SecretStr]] = {}

    def __repr__(self) -> str:
        return f"CredentialBroker(scopes={sorted(self._scopes.keys())!r})"

    def register_scope(self, scope: str, secrets: dict[str, SecretStr | str]) -> None:
        """Register a named credential scope and wire every secret value into RedactionPipeline."""
        if not scope or not scope.strip():
            raise ValueError("Credential scope name must be non-empty")
        normalized_scope = scope.strip()
        stored: dict[str, SecretStr] = {}
        for key, raw in secrets.items():
            secret_obj = raw if isinstance(raw, SecretStr) else SecretStr(raw)
            secret_val = secret_obj.get_secret_value()
            stored[key] = secret_obj
            self._register_for_redaction(secret_val)
        self._scopes[normalized_scope] = stored

    def _register_for_redaction(self, value: str) -> None:
        self._redactor.register_secret(value)
        # If the secret looks like a database or service URL, also scrub its password component.
        if "://" in value:
            try:
                parsed = urlsplit(value)
                if parsed.password:
                    self._redactor.register_secret(parsed.password)
            except ValueError:
                pass

    def list_scopes(self) -> list[str]:
        """Return registered scope names (never secret values)."""
        return sorted(self._scopes.keys())

    def checkout(self, scope: str, *, allowed_scopes: tuple[str, ...]) -> dict[str, str]:
        """Return unwrapped credentials for an explicitly authorized scope (fail closed)."""
        if scope not in allowed_scopes:
            raise CredentialScopeError(
                f"Tool is not permitted to access credential scope {scope!r}"
            )
        bundle = self._scopes.get(scope)
        if bundle is None:
            raise CredentialScopeError(f"Credential scope {scope!r} is not configured")
        return {k: v.get_secret_value() for k, v in bundle.items()}


def build_default_credential_broker(
    settings: Settings,
    redactor: RedactionPipeline,
) -> CredentialBroker:
    """Build the default Control Plane CredentialBroker populated from typed Settings."""
    broker = CredentialBroker(redactor=redactor)
    broker.register_scope(
        "synthetic_readonly_db",
        {"dsn": settings.readonly_database_url},
    )
    return broker
