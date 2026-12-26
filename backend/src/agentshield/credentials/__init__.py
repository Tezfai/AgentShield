"""Control-plane Credential Broker enforcing strict agent-to-credential separation."""

from agentshield.credentials.broker import (
    CredentialBroker,
    CredentialScopeError,
    build_default_credential_broker,
)

__all__ = [
    "CredentialBroker",
    "CredentialScopeError",
    "build_default_credential_broker",
]
