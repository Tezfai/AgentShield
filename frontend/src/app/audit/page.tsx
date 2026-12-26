"use client";

import { useCallback, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, ShieldCheck } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { AuditLogRecord, AuditVerifyResponse } from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

const EVENT_TYPES = [
  "",
  "TOOL_ALLOWED",
  "POLICY_DENIED",
  "AUTH_DENIED",
  "VALIDATION_DENIED",
  "TOOL_DENIED",
  "AGENT_CREATED",
  "AGENT_KEY_REVOKED",
  "POLICY_DRAFT_CREATED",
  "POLICY_ACTIVATED",
];

export default function AuditPage() {
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [eventType, setEventType] = useState("");
  const [toolName, setToolName] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<AuditVerifyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await controlPlaneApi.listAuditLogs({
        event_type: eventType || undefined,
        tool_name: toolName.trim() || undefined,
        limit: 100,
      });
      setLogs(data);
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to load audit logs.",
      );
    } finally {
      setLoading(false);
    }
  }, [eventType, toolName]);

  useEffect(() => {
    let cancelled = false;
    void controlPlaneApi
      .listAuditLogs({ limit: 100 })
      .then((data) => {
        if (!cancelled) {
          setLogs(data);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load audit logs.",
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

  const handleVerifyChain = async () => {
    setVerifying(true);
    setError(null);
    try {
      const res = await controlPlaneApi.verifyAuditChain();
      setVerification(res);
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Hash chain verification failed.",
      );
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            Tamper-Evident Audit History
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Append-only PostgreSQL event ledger with pre-persistence secret redaction and sequential
            SHA-256 hash chaining.
          </p>
        </div>

        <button
          id="btn-verify-audit-chain"
          type="button"
          onClick={() => void handleVerifyChain()}
          disabled={verifying}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50"
        >
          <ShieldCheck className="w-4 h-4 text-teal-400" />
          {verifying ? "Verifying SHA-256 Chain..." : "Verify Hash Chain"}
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

      {verification && (
        <div
          className={`border rounded-lg p-4 text-xs font-mono space-y-1 ${
            verification.valid
              ? "bg-emerald-50 border-emerald-200 text-emerald-900"
              : "bg-red-50 border-red-200 text-red-900"
          }`}
        >
          <div className="flex items-center gap-2">
            <DecisionBadge value={verification.valid ? "VALID" : "DEGRADED"} />
            <span>
              Checked {verification.checked_count} append-only records (last seq #
              {verification.last_seq_id ?? 0})
            </span>
          </div>
          <div className="break-all">head_hash: {verification.head_hash}</div>
          {verification.reason && <div>reason: {verification.reason}</div>}
        </div>
      )}

      <section className="bg-white border border-slate-200 rounded-lg p-4 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor="filter-event" className="block text-xs font-medium text-slate-700 mb-1">
            Event Type
          </label>
          <select
            id="filter-event"
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            className="px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-md bg-white"
          >
            {EVENT_TYPES.map((ev) => (
              <option key={ev || "all"} value={ev}>
                {ev || "ALL EVENTS"}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="filter-tool" className="block text-xs font-medium text-slate-700 mb-1">
            Tool Name
          </label>
          <input
            id="filter-tool"
            type="text"
            value={toolName}
            onChange={(e) => setToolName(e.target.value)}
            placeholder="e.g. AddNumbers"
            className="px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-md"
          />
        </div>

        <button
          id="btn-apply-audit-filter"
          type="button"
          onClick={() => void loadLogs()}
          className="px-3.5 py-1.5 text-xs font-medium bg-teal-700 text-white rounded-md hover:bg-teal-800"
        >
          Apply Filters
        </button>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-xs font-mono text-slate-500 uppercase">
                <th className="px-4 py-2.5 w-8" />
                <th className="px-4 py-2.5">Seq</th>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Event</th>
                <th className="px-4 py-2.5">Actor / Tool</th>
                <th className="px-4 py-2.5">Decision</th>
                <th className="px-4 py-2.5">Policy Ver</th>
                <th className="px-4 py-2.5">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                    {loading ? "Loading audit ledger..." : "No matching audit entries found."}
                  </td>
                </tr>
              ) : (
                logs.map((row) => {
                  const isOpen = expandedId === row.id;
                  return (
                    <tr key={row.id} className="hover:bg-slate-50/70 align-top">
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          aria-label={`Inspect audit entry ${row.seq_id}`}
                          onClick={() => setExpandedId(isOpen ? null : row.id)}
                          className="text-slate-500 hover:text-slate-900"
                        >
                          {isOpen ? (
                            <ChevronDown className="w-4 h-4" />
                          ) : (
                            <ChevronRight className="w-4 h-4" />
                          )}
                        </button>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-500 tabular-nums">
                        #{row.seq_id}
                      </td>
                      <td className="px-4 py-3" colSpan={isOpen ? 6 : 1}>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                            {formatTimestamp(row.timestamp)}
                          </span>
                          {isOpen && (
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-xs font-semibold text-slate-900">
                                {row.event_type}
                              </span>
                              <DecisionBadge value={row.decision} />
                            </div>
                          )}
                        </div>
                        {isOpen && (
                          <div className="mt-3 space-y-2 text-xs font-mono">
                            <div className="bg-slate-50 border border-slate-200 rounded p-2.5 space-y-1 break-all">
                              <div>trace_id: {row.trace_id}</div>
                              <div>rules: {row.matched_rule_ids.join(", ") || "—"}</div>
                              <div>prev_hash: {row.prev_hash}</div>
                              <div>entry_hash: {row.entry_hash}</div>
                            </div>
                            <pre className="bg-slate-950 text-slate-100 rounded p-3 overflow-x-auto">
                              {JSON.stringify(row.redacted_payload, null, 2)}
                            </pre>
                          </div>
                        )}
                      </td>
                      {!isOpen && (
                        <>
                          <td className="px-4 py-3 font-mono text-xs font-medium text-slate-900">
                            {row.event_type}
                          </td>
                          <td className="px-4 py-3 text-xs text-slate-700 font-mono">
                            {row.actor_id ?? "unauth"}
                            {row.tool_name ? ` -> ${row.tool_name}` : ""}
                          </td>
                          <td className="px-4 py-3">
                            <DecisionBadge value={row.decision} />
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-slate-600">
                            {row.policy_version_id ?? "—"}
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-slate-500">
                            {row.entry_hash.slice(0, 14)}…
                          </td>
                        </>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
