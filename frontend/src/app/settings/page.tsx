"use client";

import { useEffect, useState } from "react";
import { Lock, RefreshCw } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { SystemConfigRecord } from "@/lib/types";
import { DecisionBadge } from "@/components/Badges";

export default function SystemSettingsPage() {
  const [config, setConfig] = useState<SystemConfigRecord | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadConfig = async () => {
    setLoading(true);
    setError(null);
    try {
      setConfig(await controlPlaneApi.getSystemConfig());
    } catch (err: unknown) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to load system configuration.",
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    void controlPlaneApi
      .getSystemConfig()
      .then((res) => {
        if (!cancelled) {
          setConfig(res);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load system configuration.",
          );
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            System Configuration &amp; Security Posture
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Read-only live view of active Control Plane guardrails, sandbox isolation limits,
            egress allowlists, notifications, and redaction detectors. Secret values are never
            exposed.
          </p>
        </div>
        <button
          id="btn-refresh-config"
          type="button"
          onClick={() => void loadConfig()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-sm font-medium bg-white border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 text-red-800 px-4 py-3 rounded-md text-sm font-mono"
        >
          {error}
        </div>
      )}

      {!config ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 text-sm text-slate-500">
          {loading ? "Loading control plane posture..." : "Configuration unavailable."}
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">Policy Engine &amp; Identity</h2>
            <dl className="grid grid-cols-2 gap-y-2 text-xs">
              <dt className="text-slate-500">Environment / Version</dt>
              <dd className="font-mono text-slate-900">
                {config.app_env} / v{config.version}
              </dd>
              <dt className="text-slate-500">Policy Engine</dt>
              <dd className="font-mono text-slate-900 flex items-center gap-2">
                <span>{config.policy_engine}</span>
                <DecisionBadge value={config.opa_status} />
              </dd>
              <dt className="text-slate-500">Fail-Closed Enforcement</dt>
              <dd>
                <DecisionBadge value={config.policy_fail_closed ? "ACTIVE" : "DEGRADED"} />
              </dd>
              <dt className="text-slate-500">Admin Auth Mode</dt>
              <dd className="font-mono text-slate-900">
                {config.admin_auth_mode} (Auth0:{" "}
                {config.auth0_configured ? "configured" : "not set"})
              </dd>
              <dt className="text-slate-500">Bootstrap Token Fallback</dt>
              <dd className="font-mono text-slate-900">
                {config.allow_bootstrap_admin_token ? "enabled (non-prod only)" : "disabled"}
              </dd>
              <dt className="text-slate-500">JWT TTL / Key ID</dt>
              <dd className="font-mono text-slate-900">
                {config.jwt_access_token_ttl_minutes}m / kid={config.crypto_key_id}
              </dd>
            </dl>
          </section>

          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">
              Docker Sandbox &amp; Network Egress
            </h2>
            <dl className="grid grid-cols-2 gap-y-2 text-xs">
              <dt className="text-slate-500">Sandbox Runtime</dt>
              <dd className="flex items-center gap-2">
                <DecisionBadge value={config.sandbox_healthy ? "OK" : "UNAVAILABLE"} />
                <span className="font-mono text-slate-700 truncate">
                  {config.sandbox_python_image}
                </span>
              </dd>
              <dt className="text-slate-500">Memory / PIDs Caps</dt>
              <dd className="font-mono text-slate-900">
                {config.sandbox_memory_mb} MiB / {config.sandbox_pids_limit} PIDs
              </dd>
              <dt className="text-slate-500">Egress Allowlist</dt>
              <dd className="font-mono text-slate-900">
                {config.egress_allowed_hosts.length > 0
                  ? config.egress_allowed_hosts.join(", ")
                  : "EMPTY (Default-Deny All Egress)"}
              </dd>
              <dt className="text-slate-500">Egress HTTP / Max Redirects</dt>
              <dd className="font-mono text-slate-900">
                {config.egress_allow_http_in_non_prod ? "HTTP allowed (non-prod)" : "HTTPS-only"} /{" "}
                {config.egress_max_redirects} hops
              </dd>
              <dt className="text-slate-500">SQL Guardrails</dt>
              <dd className="font-mono text-slate-900">
                max {config.sql_max_rows} rows / {config.sql_statement_timeout_ms}ms timeout
              </dd>
              <dt className="text-slate-500">LLM Provider / SDK Tracing</dt>
              <dd className="font-mono text-slate-900">
                {config.llm_provider} / external tracing{" "}
                {config.openai_tracing_disabled ? "disabled" : "enabled"}
              </dd>
              <dt className="text-slate-500">OpenTelemetry Exporter</dt>
              <dd className="font-mono text-slate-900 flex items-center gap-2">
                <span>{config.otel_exporter_mode}</span>
                <DecisionBadge
                  value={config.otel_redaction_enforced ? "ACTIVE" : "DEGRADED"}
                />
              </dd>
              <dt className="text-slate-500">OTLP Endpoint / External</dt>
              <dd className="font-mono text-slate-900 truncate">
                {config.otel_otlp_endpoint} (
                {config.otel_allow_external_export ? "external allowed" : "loopback-only"})
              </dd>
            </dl>
          </section>

          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900">
              HITL Approvals, Notifications &amp; Quotas
            </h2>
            <dl className="grid grid-cols-2 gap-y-2 text-xs">
              <dt className="text-slate-500">Notification Mode</dt>
              <dd className="font-mono text-slate-900">{config.notification_mode}</dd>
              <dt className="text-slate-500">Resend Email / Webhook</dt>
              <dd className="font-mono text-slate-900">
                Resend: {config.resend_configured ? "configured" : "inactive"} &bull; Webhook:{" "}
                {config.webhook_configured ? "configured" : "inactive"}
              </dd>
              <dt className="text-slate-500">Webhook Allowlist</dt>
              <dd className="font-mono text-slate-900">
                {config.webhook_allowed_hosts.length > 0
                  ? config.webhook_allowed_hosts.join(", ")
                  : "EMPTY (Default-Deny)"}
              </dd>
              <dt className="text-slate-500">Approval Default TTL</dt>
              <dd className="font-mono text-slate-900">{config.approval_default_ttl_seconds}s</dd>
              <dt className="text-slate-500">Default Rate / Token Budget</dt>
              <dd className="font-mono text-slate-900">
                {config.default_max_calls_per_minute}/min &bull;{" "}
                {config.default_max_tokens_per_hour.toLocaleString()} tok/hr
              </dd>
              <dt className="text-slate-500">Idempotency Retention</dt>
              <dd className="font-mono text-slate-900">{config.idempotency_ttl_hours}h</dd>
              <dt className="text-slate-500">Multi-Agent Delegation Caps</dt>
              <dd className="font-mono text-slate-900">
                max depth {config.delegation_max_depth} &bull; max TTL{" "}
                {config.delegation_max_ttl_seconds}s
              </dd>
              <dt className="text-slate-500">Anomaly Circuit Breaker</dt>
              <dd className="font-mono text-slate-900 flex items-center gap-2">
                <DecisionBadge
                  value={config.anomaly_circuit_breaker_enabled ? "ACTIVE" : "DISABLED"}
                />
                <span>
                  {config.anomaly_denial_burst_threshold} denials /{" "}
                  {config.anomaly_denial_window_seconds}s
                </span>
              </dd>
            </dl>
          </section>

          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-teal-700" />
              <h2 className="text-sm font-semibold text-slate-900">
                Credential Broker Scopes &amp; Redaction Detectors
              </h2>
            </div>
            <div className="space-y-2">
              <div className="text-xs text-slate-500">
                Registered Control-Plane Credential Scopes (names only — secrets never leave
                backend):
              </div>
              <div className="flex flex-wrap gap-1.5">
                {config.credential_broker_scopes.map((scope) => (
                  <span
                    key={scope}
                    className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 font-mono text-xs text-slate-800"
                  >
                    {scope}
                  </span>
                ))}
              </div>
            </div>
            <div className="space-y-2 pt-2 border-t border-slate-100">
              <div className="text-xs text-slate-500">
                Active Pre-Persistence Secret &amp; PII Redaction Patterns:
              </div>
              <div className="flex flex-wrap gap-1.5">
                {config.redaction_pattern_labels.map((label) => (
                  <span
                    key={label}
                    className="px-2 py-0.5 rounded bg-teal-50 border border-teal-200 font-mono text-[11px] text-teal-900"
                  >
                    {label}
                  </span>
                ))}
              </div>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
