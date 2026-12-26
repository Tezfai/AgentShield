"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { AuditLogRecord, DashboardSummary } from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

export default function OverviewPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [recentLogs, setRecentLogs] = useState<AuditLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchData = useCallback(async () => {
    const [sum, logs] = await Promise.all([
      controlPlaneApi.getDashboardSummary(),
      controlPlaneApi.listAuditLogs({ limit: 10 }),
    ]);
    return { sum, logs };
  }, []);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { sum, logs } = await fetchData();
      setSummary(sum);
      setRecentLogs(logs);
    } catch (err) {
      if (err instanceof ControlPlaneApiError) {
        setError(`${err.errorCode}: ${err.message}`);
      } else {
        setError("Failed to fetch control plane metrics.");
      }
    } finally {
      setLoading(false);
    }
  }, [fetchData]);

  useEffect(() => {
    let cancelled = false;
    void fetchData()
      .then(({ sum, logs }) => {
        if (!cancelled) {
          setSummary(sum);
          setRecentLogs(logs);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to fetch control plane metrics.",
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
  }, [fetchData]);

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            Security Overview
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Live control plane posture, deterministic OPA enforcement status, and recent mediated
            events.
          </p>
        </div>
        <button
          id="btn-refresh-overview"
          type="button"
          onClick={() => void loadData()}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3 py-1.5 text-sm font-medium bg-white border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50"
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

      {summary && (
        <>
          <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-medium text-slate-500 uppercase tracking-wide">
                OPA Policy Engine
              </div>
              <div className="mt-2 flex items-center justify-between">
                <DecisionBadge value={summary.opa_status} />
                <span className="text-xs font-mono text-slate-600">
                  {summary.active_policy_version ?? "unseeded"}
                </span>
              </div>
              <div className="mt-2 text-xs text-slate-500 truncate">
                {summary.active_policy_name ?? "No active bundle"}
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-medium text-slate-500 uppercase tracking-wide">
                Audit Chain Integrity
              </div>
              <div className="mt-2 flex items-center justify-between">
                <DecisionBadge value={summary.audit_chain_valid ? "VALID" : "DEGRADED"} />
                <span className="text-sm font-semibold tabular-nums text-slate-900">
                  {summary.audit_events_total} events
                </span>
              </div>
              <div className="mt-2 text-xs text-slate-500">
                Append-only PostgreSQL + SHA-256 chain
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-medium text-slate-500 uppercase tracking-wide">
                Governed Inventory
              </div>
              <div className="mt-2 flex items-baseline gap-4 tabular-nums">
                <div>
                  <span className="text-2xl font-semibold text-slate-900">
                    {summary.agents_active}
                  </span>
                  <span className="text-xs text-slate-500 ml-1">
                    / {summary.agents_total} agents
                  </span>
                </div>
                <div>
                  <span className="text-2xl font-semibold text-slate-900">
                    {summary.tools_enabled}
                  </span>
                  <span className="text-xs text-slate-500 ml-1">tools</span>
                </div>
              </div>
              <div className="mt-1 text-xs text-slate-500">
                Manifest-pinned schemas &amp; HMAC keys
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-medium text-slate-500 uppercase tracking-wide">
                Mediation Outcomes
              </div>
              <div className="mt-2 grid grid-cols-3 gap-2 text-center tabular-nums">
                <div className="bg-emerald-50 rounded py-1">
                  <div className="text-base font-semibold text-emerald-800">
                    {summary.audit_allowed_count}
                  </div>
                  <div className="text-[10px] font-mono text-emerald-700">ALLOW</div>
                </div>
                <div className="bg-red-50 rounded py-1">
                  <div className="text-base font-semibold text-red-800">
                    {summary.audit_denied_count}
                  </div>
                  <div className="text-[10px] font-mono text-red-700">DENIED</div>
                </div>
                <div className="bg-amber-50 rounded py-1">
                  <div className="text-base font-semibold text-amber-800">
                    {summary.audit_auth_denied_count}
                  </div>
                  <div className="text-[10px] font-mono text-amber-700">AUTH 401</div>
                </div>
              </div>
            </div>
          </section>

          <section className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Link
              href="/approvals"
              className="bg-white border border-slate-200 rounded-lg p-4 hover:border-slate-300 transition-colors"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="text-sm font-semibold text-slate-900">Human Approval Queue</div>
                <span
                  className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-semibold tabular-nums ${
                    summary.pending_approvals_count > 0
                      ? "bg-amber-100 text-amber-900"
                      : "bg-slate-100 text-slate-600"
                  }`}
                >
                  {summary.pending_approvals_count} pending
                </span>
              </div>
              <p className="text-xs text-slate-600 mt-1">
                Review cryptographically bound high-risk actions, inspect canonical arguments, and
                submit audited approvals or rejections.
              </p>
            </Link>
            <Link
              href="/agents"
              className="bg-white border border-slate-200 rounded-lg p-4 hover:border-slate-300 transition-colors"
            >
              <div className="text-sm font-semibold text-slate-900">Provision &amp; Revoke Agents</div>
              <p className="text-xs text-slate-600 mt-1">
                Issue 256-bit peppered HMAC agent keys, inspect roles, and immediately revoke
                compromised credentials.
              </p>
            </Link>
            <Link
              href="/policies"
              className="bg-white border border-slate-200 rounded-lg p-4 hover:border-slate-300 transition-colors"
            >
              <div className="text-sm font-semibold text-slate-900">
                Edit Rego &amp; Simulate Decisions
              </div>
              <p className="text-xs text-slate-600 mt-1">
                Validate draft Rego v1 bundles against OPA, dry-run simulations with session taint,
                and activate or roll back atomically.
              </p>
            </Link>
            <Link
              href="/audit"
              className="bg-white border border-slate-200 rounded-lg p-4 hover:border-slate-300 transition-colors"
            >
              <div className="text-sm font-semibold text-slate-900">Inspect Tamper-Evident Audit</div>
              <p className="text-xs text-slate-600 mt-1">
                Filter pre-redacted tool invocations, inspect matched policy rules, and run full
                cryptographic hash-chain verification.
              </p>
            </Link>
          </section>
        </>
      )}

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">Recent Security Events</h2>
          <Link href="/audit" className="text-xs font-medium text-teal-700 hover:text-teal-900">
            View full audit log &rarr;
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-xs font-mono text-slate-500 uppercase">
                <th className="px-4 py-2.5">Seq</th>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Event</th>
                <th className="px-4 py-2.5">Actor / Tool</th>
                <th className="px-4 py-2.5">Decision</th>
                <th className="px-4 py-2.5">Matched Rules</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {recentLogs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 text-sm">
                    {loading ? "Loading live control plane telemetry..." : "No audit events recorded yet."}
                  </td>
                </tr>
              ) : (
                recentLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70">
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-500 tabular-nums">
                      #{log.seq_id}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-600 whitespace-nowrap tabular-nums">
                      {formatTimestamp(log.timestamp)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs font-medium text-slate-900">
                      {log.event_type}
                    </td>
                    <td className="px-4 py-2.5 text-xs text-slate-700">
                      <span className="font-mono">{log.actor_id ?? "unauthenticated"}</span>
                      {log.tool_name && (
                        <span className="text-slate-400"> &rarr; {log.tool_name}</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5">
                      <DecisionBadge value={log.decision} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-600">
                      {log.matched_rule_ids.join(", ") || "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
