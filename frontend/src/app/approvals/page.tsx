"use client";

import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Clock, RefreshCw, ShieldAlert, XCircle } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { ApprovalRecord } from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

const STATUS_TABS = [
  { key: "PENDING", label: "Pending" },
  { key: "EXECUTED", label: "Executed" },
  { key: "REJECTED", label: "Rejected" },
  { key: "EXPIRED", label: "Expired" },
  { key: "FAILED", label: "Failed" },
  { key: "ALL", label: "All" },
] as const;

export default function ApprovalsPage() {
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("PENDING");
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [submittingId, setSubmittingId] = useState<string | null>(null);
  const [highlightedId, setHighlightedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);

  const fetchApprovals = useCallback(async (filter: string) => {
    return controlPlaneApi.listApprovals(filter === "ALL" ? { limit: 100 } : { status: filter, limit: 100 });
  }, []);

  const refreshQueue = useCallback(
    async (filter: string) => {
      setLoading(true);
      setError(null);
      try {
        const rows = await fetchApprovals(filter);
        setApprovals(rows);
      } catch (err: unknown) {
        setError(
          err instanceof ControlPlaneApiError
            ? `${err.errorCode}: ${err.message}`
            : "Failed to load approval queue.",
        );
      } finally {
        setLoading(false);
      }
    },
    [fetchApprovals],
  );

  useEffect(() => {
    let cancelled = false;
    const params =
      typeof window !== "undefined" ? new URLSearchParams(window.location.search) : null;
    const linkedId = params?.get("approval_id") ?? null;

    void fetchApprovals(statusFilter)
      .then((rows) => {
        if (!cancelled) {
          setApprovals(rows);
          setError(null);
          if (linkedId) {
            setHighlightedId(linkedId);
          }
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load approval queue.",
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
  }, [fetchApprovals, statusFilter]);

  async function handleDecide(approval: ApprovalRecord, decision: "APPROVED" | "REJECTED") {
    const note = (notes[approval.id] ?? "").trim();
    if (note.length < 5) {
      setError("A justification note of at least 5 characters is required before deciding.");
      return;
    }

    setSubmittingId(approval.id);
    setError(null);
    setBanner(null);

    try {
      const updated = await controlPlaneApi.decideApproval(approval.id, { decision, note });
      setBanner(
        `Approval ${updated.id.slice(0, 8)} transitioned to ${updated.status} (binding ${updated.binding_sha256.slice(0, 12)}...).`,
      );
      await refreshQueue(statusFilter);
    } catch (err: unknown) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Approval decision failed.",
      );
      await refreshQueue(statusFilter);
    } finally {
      setSubmittingId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            Human Approval Queue (HITL)
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Cryptographically bound high-risk tool invocations requiring authenticated human
            sign-off. Every approval revalidates agent status, active keys, tool manifest, and live
            OPA policy prior to single-use execution.
          </p>
        </div>
        <button
          id="btn-refresh-approvals"
          type="button"
          onClick={() => void refreshQueue(statusFilter)}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3 py-1.5 text-sm font-medium bg-white border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
        {STATUS_TABS.map((tab) => {
          const active = statusFilter === tab.key;
          return (
            <button
              key={tab.key}
              id={`tab-approvals-${tab.key.toLowerCase()}`}
              type="button"
              onClick={() => {
                setLoading(true);
                setStatusFilter(tab.key);
              }}
              className={`px-3 py-1.5 rounded-md text-xs font-mono font-medium transition-colors ${
                active
                  ? "bg-slate-900 text-white"
                  : "bg-white border border-slate-200 text-slate-700 hover:bg-slate-50"
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {banner && (
        <div
          role="status"
          className="bg-emerald-50 border border-emerald-200 text-emerald-900 px-4 py-3 rounded-md text-sm font-mono"
        >
          {banner}
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 text-red-800 px-4 py-3 rounded-md text-sm font-mono"
        >
          {error}
        </div>
      )}

      {approvals.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg px-6 py-10 text-center text-sm text-slate-500">
          {loading
            ? "Loading approval requests..."
            : `No approval requests with status ${statusFilter}.`}
        </div>
      ) : (
        <div className="space-y-4">
          {approvals.map((item) => {
            const isHighlighted = highlightedId === item.id;
            const isPending = item.status === "PENDING";
            const busy = submittingId === item.id;

            return (
              <article
                key={item.id}
                className={`bg-white border rounded-lg p-5 space-y-4 ${
                  isHighlighted ? "border-teal-500 ring-2 ring-teal-500/20" : "border-slate-200"
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0" />
                      <span className="font-mono font-semibold text-slate-900">
                        {item.tool_name}
                      </span>
                      <span className="font-mono text-xs text-slate-500">v{item.tool_version}</span>
                      <DecisionBadge value={item.status} />
                    </div>
                    <div className="text-xs text-slate-600">
                      Agent <span className="font-mono font-medium text-slate-900">{item.agent_name}</span>
                      {item.acting_user_id && (
                        <>
                          {" "}
                          &bull; Initiator{" "}
                          <span className="font-mono text-slate-800">{item.acting_user_id}</span>
                        </>
                      )}{" "}
                      &bull; Policy <span className="font-mono">{item.policy_version_id}</span>
                    </div>
                  </div>
                  <div className="text-right text-xs font-mono text-slate-500 space-y-0.5 tabular-nums">
                    <div className="inline-flex items-center gap-1">
                      <Clock className="w-3.5 h-3.5" />
                      Expires: {formatTimestamp(item.expires_at)}
                    </div>
                    <div>Created: {formatTimestamp(item.created_at)}</div>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 text-xs font-mono bg-slate-50 border border-slate-200 rounded-md p-3">
                  <div>
                    <div className="text-slate-500 uppercase text-[10px]">Triggered Rules</div>
                    <div className="text-slate-900 mt-0.5">
                      {item.matched_rule_ids.join(", ") || "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 uppercase text-[10px]">Binding SHA-256</div>
                    <div className="text-slate-800 mt-0.5 break-all">{item.binding_sha256}</div>
                  </div>
                  <div>
                    <div className="text-slate-500 uppercase text-[10px]">
                      Canonical Args SHA-256
                    </div>
                    <div className="text-slate-800 mt-0.5 break-all">
                      {item.canonical_args_sha256}
                    </div>
                  </div>
                </div>

                <div>
                  <div className="text-xs font-mono font-medium text-slate-500 mb-1 uppercase">
                    Canonical Arguments (Pre-Redacted)
                  </div>
                  <pre className="bg-slate-950 text-slate-100 rounded-md p-3 text-xs font-mono overflow-x-auto">
                    {JSON.stringify(item.canonical_args_redacted, null, 2)}
                  </pre>
                </div>

                {isPending ? (
                  <div className="border-t border-slate-200 pt-4 space-y-3">
                    <div>
                      <label
                        htmlFor={`note-${item.id}`}
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Mandatory Audit Justification (min 5 chars)
                      </label>
                      <textarea
                        id={`note-${item.id}`}
                        rows={2}
                        value={notes[item.id] ?? ""}
                        onChange={(e) =>
                          setNotes((prev) => ({ ...prev, [item.id]: e.target.value }))
                        }
                        placeholder="Record reason for approving or rejecting this action..."
                        className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500"
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleDecide(item, "APPROVED")}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-sm font-medium bg-emerald-700 text-white hover:bg-emerald-800 disabled:opacity-50"
                      >
                        <CheckCircle2 className="w-4 h-4" />
                        {busy ? "Processing..." : "Approve & Execute"}
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleDecide(item, "REJECTED")}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-sm font-medium bg-red-700 text-white hover:bg-red-800 disabled:opacity-50"
                      >
                        <XCircle className="w-4 h-4" />
                        Reject Action
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="border-t border-slate-200 pt-3 space-y-2 text-xs">
                    <div className="flex flex-wrap gap-4 text-slate-600">
                      <span>
                        Decided By:{" "}
                        <span className="font-mono text-slate-900">
                          {item.decided_by ?? "system"}
                        </span>
                      </span>
                      <span>
                        Decided At:{" "}
                        <span className="font-mono text-slate-900">
                          {formatTimestamp(item.decided_at)}
                        </span>
                      </span>
                      {item.decision_note && (
                        <span>
                          Note:{" "}
                          <span className="text-slate-900">{item.decision_note}</span>
                        </span>
                      )}
                    </div>
                    {item.execution_result_redacted && (
                      <div>
                        <div className="font-mono text-[11px] text-slate-500 uppercase mb-1">
                          Execution Result (Sanitized)
                        </div>
                        <pre className="bg-emerald-950 text-emerald-100 rounded-md p-3 text-xs font-mono overflow-x-auto">
                          {JSON.stringify(item.execution_result_redacted, null, 2)}
                        </pre>
                      </div>
                    )}
                    {item.execution_error && (
                      <div className="bg-red-50 border border-red-200 text-red-800 rounded-md px-3 py-2 font-mono">
                        {item.execution_error}
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
