"""Typed environment-driven configuration for AgentShield Control Plane."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Core Control Plane
    app_env: Literal["development", "test", "staging", "production"] = "development"
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    cors_allowed_origins: str = "http://localhost:3000"

    # PostgreSQL (separate runtime vs. migration URLs for least privilege)
    database_url: SecretStr = Field(
        default=SecretStr(
            "postgresql+asyncpg://agentshield_app:agentshield_local_app_dev@127.0.0.1:5432/agentshield"
        )
    )
    database_migration_url: SecretStr = Field(
        default=SecretStr(
            "postgresql+asyncpg://agentshield_migrator:agentshield_local_migrator_dev@127.0.0.1:5432/agentshield"
        )
    )

    # Policy Engine (OPA/Rego primary; Phase 1 baseline retained as pluggable option)
    policy_engine: Literal["phase1_baseline", "opa"] = "opa"
    opa_url: str = "http://127.0.0.1:8181"
    opa_timeout_ms: int = Field(default=1000, ge=50, le=30000)
    policy_fail_closed: bool = True
    default_policy_path: str = "../policies/agentshield/authz.rego"

    # Admin Auth & OIDC / RBAC
    admin_auth_mode: Literal["local", "auth0"] = "local"
    allow_bootstrap_admin_token: bool = True
    auth0_domain: str | None = None
    auth0_audience: str | None = None
    auth0_roles_claim: str = "https://agentshield.local/roles"

    # Cryptographic keys & peppers (never printed or logged)
    agent_key_pepper: SecretStr = Field(
        default=SecretStr("dev-only-insecure-pepper-replace-with-64-hex-chars-in-env")
    )
    admin_bootstrap_token: SecretStr = Field(
        default=SecretStr("dev-only-bootstrap-admin-token-replace-in-env")
    )
    jwt_signing_secret: SecretStr = Field(
        default=SecretStr("dev-only-jwt-secret-replace-with-64-hex-chars-in-env")
    )
    jwt_access_token_ttl_minutes: int = Field(default=30, ge=1, le=1440)
    audit_signing_key: SecretStr = Field(
        default=SecretStr("dev-only-audit-key-replace-with-64-hex-chars-in-env")
    )
    crypto_key_id: str = Field(default="v1", min_length=1, max_length=32)

    # Quotas, Idempotency & Tool execution bounds
    default_max_calls_per_minute: int = Field(default=60, ge=1, le=10000)
    default_max_tokens_per_hour: int = Field(default=100000, ge=100, le=100_000_000)
    idempotency_ttl_hours: int = Field(default=24, ge=1, le=168)
    tool_default_timeout_ms: int = Field(default=5000, ge=100, le=60000)
    max_payload_bytes: int = Field(default=65536, ge=1024, le=1048576)
    max_json_depth: int = Field(default=10, ge=2, le=32)

    # Phase 4: Hardened Docker Sandbox Isolation
    sandbox_docker_socket: str = "/var/run/docker.sock"
    sandbox_docker_url: str | None = None
    sandbox_python_image: str = "agentshield-python-sandbox:local"
    sandbox_memory_mb: int = Field(default=128, ge=32, le=1024)
    sandbox_nano_cpus: int = Field(default=500_000_000, ge=100_000_000, le=2_000_000_000)
    sandbox_pids_limit: int = Field(default=32, ge=8, le=256)
    sandbox_tmpfs_mb: int = Field(default=16, ge=4, le=128)
    sandbox_max_output_bytes: int = Field(default=65536, ge=1024, le=1_048_576)

    # Phase 4: SSRF-Guarded Egress Proxy (default-deny: empty allowlist blocks all egress)
    egress_allowed_hosts: str = ""
    egress_allow_http_in_non_prod: bool = False
    egress_timeout_ms: int = Field(default=5000, ge=100, le=30000)
    egress_max_response_bytes: int = Field(default=65536, ge=1024, le=1_048_576)
    egress_max_redirects: int = Field(default=3, ge=0, le=5)

    # Phase 4: Parameterized Read-Only SQL Tool (dedicated least-privilege DB role)
    readonly_database_url: SecretStr = Field(
        default=SecretStr(
            "postgresql+asyncpg://agentshield_readonly:agentshield_local_readonly_dev@127.0.0.1:5432/agentshield"
        )
    )
    sql_statement_timeout_ms: int = Field(default=2000, ge=100, le=15000)
    sql_max_rows: int = Field(default=50, ge=1, le=200)

    # Phase 5: Cryptographically Bound HITL Approvals & Notifications
    approval_default_ttl_seconds: int = Field(default=900, ge=1, le=86400)
    approval_ui_base_url: str = "http://localhost:3000/approvals"
    notification_mode: Literal["mock", "resend", "webhook", "multi"] = "mock"
    resend_api_key: SecretStr | None = None
    resend_from_email: str = "approvals@agentshield.local"
    resend_approver_emails: str = ""
    webhook_url: str | None = None
    webhook_allowed_hosts: str = ""
    webhook_signing_secret: SecretStr = Field(
        default=SecretStr("dev-only-webhook-secret-replace-with-64-hex-chars-in-env")
    )

    # LLM Provider (mock default for zero-cost reproducible dev/CI; openai & anthropic opt-in)
    llm_provider: Literal["mock", "openai", "anthropic"] = "mock"
    openai_api_key: SecretStr | None = None
    openai_default_model: str = "gpt-4.1-mini"
    openai_tracing_disabled: bool = True
    anthropic_api_key: SecretStr | None = None
    anthropic_default_model: str = "claude-sonnet-4-20250514"

    # Phase 7: OpenTelemetry Distributed Tracing & Span Redaction
    otel_exporter_mode: Literal["disabled", "otlp_http", "memory"] = "disabled"
    otel_service_name: str = Field(
        default="agentshield-control-plane", min_length=1, max_length=128
    )
    otel_exporter_otlp_endpoint: str = "http://127.0.0.1:4318/v1/traces"
    otel_redaction_enabled: bool = True
    otel_allow_external_export: bool = False
    otel_export_timeout_seconds: int = Field(default=3, ge=1, le=30)

    # Phase 9: Multi-Agent Delegation Attenuation & Automated Denial-Burst Circuit Breaker
    delegation_max_depth: int = Field(default=3, ge=1, le=8)
    delegation_max_ttl_seconds: int = Field(default=300, ge=10, le=3600)
    anomaly_circuit_breaker_enabled: bool = True
    anomaly_denial_burst_threshold: int = Field(default=10, ge=2, le=500)
    anomaly_denial_window_seconds: int = Field(default=60, ge=10, le=3600)

    @field_validator("policy_fail_closed")
    @classmethod
    def enforce_fail_closed(cls, value: bool) -> bool:
        if not value:
            raise ValueError("POLICY_FAIL_CLOSED cannot be disabled; fail-closed is non-negotiable")
        return value

    @field_validator("otel_redaction_enabled")
    @classmethod
    def enforce_otel_redaction(cls, value: bool) -> bool:
        if not value:
            raise ValueError(
                "OTEL_REDACTION_ENABLED cannot be disabled; span redaction is non-negotiable"
            )
        return value

    @field_validator(
        "agent_key_pepper",
        "admin_bootstrap_token",
        "jwt_signing_secret",
        "audit_signing_key",
        "webhook_signing_secret",
    )
    @classmethod
    def validate_non_empty_secret(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value().strip()) < 16:
            raise ValueError("Security secrets must be at least 16 characters long")
        return value

    @model_validator(mode="after")
    def enforce_production_security_invariants(self) -> Settings:
        if self.app_env == "production" and self.allow_bootstrap_admin_token:
            raise ValueError(
                "ALLOW_BOOTSTRAP_ADMIN_TOKEN must be false in production; use JWT/OIDC RBAC"
            )
        if self.app_env == "production" and self.egress_allow_http_in_non_prod:
            raise ValueError(
                "EGRESS_ALLOW_HTTP_IN_NON_PROD cannot be enabled in production; HTTPS is required"
            )
        if self.admin_auth_mode == "auth0" and (not self.auth0_domain or not self.auth0_audience):
            raise ValueError(
                "AUTH0_DOMAIN and AUTH0_AUDIENCE are required when ADMIN_AUTH_MODE=auth0"
            )
        if self.otel_exporter_mode == "otlp_http":
            parsed_otel = urlparse(self.otel_exporter_otlp_endpoint)
            if parsed_otel.scheme not in {"http", "https"} or not parsed_otel.hostname:
                raise ValueError(
                    "OTEL_EXPORTER_OTLP_ENDPOINT must be a valid http(s) URL when enabled"
                )
            host_lower = parsed_otel.hostname.lower()
            allowed_local_hosts = {"127.0.0.1", "localhost", "::1", "jaeger"}
            if not self.otel_allow_external_export and host_lower not in allowed_local_hosts:
                raise ValueError(
                    "Non-local OTEL_EXPORTER_OTLP_ENDPOINT blocked by zero-exfiltration default; "
                    "set OTEL_ALLOW_EXTERNAL_EXPORT=true only with explicit authorization"
                )
        return self

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_allowed_origins.split(",") if origin.strip()]

    @property
    def egress_allowed_hosts_list(self) -> tuple[str, ...]:
        return tuple(
            host.strip().lower()
            for host in self.egress_allowed_hosts.split(",")
            if host.strip()
        )

    @property
    def webhook_allowed_hosts_list(self) -> tuple[str, ...]:
        return tuple(
            host.strip().lower()
            for host in self.webhook_allowed_hosts.split(",")
            if host.strip()
        )

    @property
    def resend_approver_emails_list(self) -> list[str]:
        return [
            email.strip()
            for email in self.resend_approver_emails.split(",")
            if email.strip()
        ]

    def registered_runtime_secrets(self) -> set[str]:
        """Return active secret strings for exact-match scrubbing in RedactionPipeline."""
        secrets: set[str] = {
            self.agent_key_pepper.get_secret_value(),
            self.admin_bootstrap_token.get_secret_value(),
            self.jwt_signing_secret.get_secret_value(),
            self.audit_signing_key.get_secret_value(),
            self.webhook_signing_secret.get_secret_value(),
            self.database_url.get_secret_value(),
            self.readonly_database_url.get_secret_value(),
        }
        if self.openai_api_key is not None:
            key = self.openai_api_key.get_secret_value().strip()
            if key and not key.startswith("sk-proj-REPLACE"):
                secrets.add(key)
        if self.anthropic_api_key is not None:
            akey = self.anthropic_api_key.get_secret_value().strip()
            if akey and not akey.startswith("sk-ant-REPLACE"):
                secrets.add(akey)
        if self.resend_api_key is not None:
            rkey = self.resend_api_key.get_secret_value().strip()
            if rkey and not rkey.startswith("re_REPLACE"):
                secrets.add(rkey)
        return {s for s in secrets if len(s) >= 8}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached Settings loader for FastAPI dependency injection."""
    return Settings()
