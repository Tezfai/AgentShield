"use client";

import { useCallback, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, RefreshCw, ShieldAlert } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { AgentContainResponse, IncidentsSummaryResponse } from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

const SEVERITY_TABS = ["ALL", "critical", "high", "medium"] as const;

export default function IncidentsPage() {
  const [data, setData] = useState<IncidentsSummaryResponse | null>(null);
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [containReason, setContainReason] = useState("");
  const [containingAgentId, setContainingAgentId] = useState<string | null>(null);
  const [containmentResult, setContainmentResult] = useState<AgentContainResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchIncidents = useCallback(async (sev: string) => {
    return controlPlaneApi.listIncidents(
      sev === "ALL" ? { limit: 150 } : { severity: sev, limit: 150 },
    );
  }, []);

  const refresh = useCallback(
    async (sev: string) => {
      setLoading(true);
      setError(null);
      try {
        setData(await fetchIncidents(sev));
      } catch (err: unknown) {
        setError(
          err instanceof ControlPlaneApiError
            ? `${err.errorCode}: ${err.message}`
            : "Failed to load security incidents.",
        );
      } finally {
        setLoading(false);
      }
    },
    [fetchIncidents],
  );

  const handleContainAgent = async (agentId: string) => {
    const trimmed = containReason.trim();
    if (trimmed.length < 5) {
      setError("Enter a SOC containment reason (at least 5 characters).");
      return;
    }
    setContainingAgentId(agentId);
    setError(null);
    setContainmentResult(null);
    try {
      const res = await controlPlaneApi.containAgent(agentId, trimmed);
      setContainmentResult(res);
      setContainReason("");
      await refresh(severityFilter);
    } catch (err: unknown) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to execute SOC emergency containment.",
      );
    } finally {
      setContainingAgentId(null);
    }
  };

  useEffect(() => {
    let cancelled = false;
    void fetchIncidents(severityFilter)
      .then((res) => {
        if (!cancelled) {
          setData(res);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load security incidents.",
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
  }, [fetchIncidents, severityFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            Security Incidents &amp; Blocked Actions
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Aggregated security violations from the append-only audit ledger — including blocked
            SSRF pivots, MCP rug-pull mutations, SQL AST violations, taint blocks, failed auth, and
            HITL revalidation denials, with one-click SOC emergency containment.
          </p>
        </div>
        <button
          id="btn-refresh-incidents"
          type="button"
          onClick={() => void refresh(severityFilter)}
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

      {containmentResult && (
        <div className="bg-red-50 border border-red-300 text-red-950 px-4 py-3 rounded-md text-xs font-mono space-y-1">
          <div className="font-semibold">
            SOC Emergency Containment Executed on {containmentResult.agent.name}
          </div>
          <div>
            Status: suspended &bull; Revoked API Keys: {containmentResult.revoked_keys_count} &bull;
            Auto-Rejected HITL Approvals: {containmentResult.rejected_approvals_count} &bull;
            trace_id: {containmentResult.trace_id}
          </div>
        </div>
      )}

      {data && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-7 grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-white border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-mono text-slate-500 uppercase">Total Blocked</div>
              <div className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">
                {data.total}
              </div>
            </div>
            <div className="bg-red-50 border border-red-200 rounded-lg p-4">
              <div className="text-xs font-mono text-red-700 uppercase">Critical</div>
              <div className="mt-1 text-2xl font-semibold text-red-900 tabular-nums">
                {data.critical_count}
              </div>
            </div>
            <div className="bg-amber-50 border border-amber-200 rounded-lg p-4">
              <div className="text-xs font-mono text-amber-800 uppercase">High</div>
              <div className="mt-1 text-2xl font-semibold text-amber-900 tabular-nums">
                {data.high_count}
              </div>
            </div>
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-4">
              <div className="text-xs font-mono text-slate-600 uppercase">Medium</div>
              <div className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">
                {data.medium_count}
              </div>
            </div>
          </div>

          <div className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-4">
            <div className="text-xs font-mono text-slate-500 uppercase mb-2">
              Top Triggered Security Rules
            </div>
            {data.top_rules.length === 0 ? (
              <div className="text-xs text-slate-500">No rule violations recorded yet.</div>
            ) : (
              <div className="space-y-1.5">
                {data.top_rules.slice(0, 5).map((r) => (
                  <div
                    key={r.rule_id}
                    className="flex items-center justify-between gap-2 text-xs font-mono"
                  >
                    <span className="text-slate-800 truncate">{r.rule_id}</span>
                    <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 tabular-nums">
                      {r.count}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-3">
        {SEVERITY_TABS.map((sev) => {
          const active = severityFilter === sev;
          return (
            <button
              key={sev}
              type="button"
              onClick={() => {
                setLoading(true);
                setSeverityFilter(sev);
              }}
              className={`px-3 py-1.5 rounded-md text-xs font-mono font-medium uppercase ${
                active
                  ? "bg-slate-900 text-white"
                  : "bg-white border border-slate-200 text-slate-700 hover:bg-slate-50"
              }`}
            >
              {sev}
            </button>
          );
        })}
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-xs font-mono text-slate-500 uppercase">
                <th className="px-4 py-2.5 w-8" />
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Category / Event</th>
                <th className="px-4 py-2.5">Actor / Tool</th>
                <th className="px-4 py-2.5">Matched Rules</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {!data || data.items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                    {loading ? "Loading security incidents..." : "No matching security incidents."}
                  </td>
                </tr>
              ) : (
                data.items.map((item) => {
                  const isOpen = expandedId === item.id;
                  return (
                    <tr key={item.id} className="hover:bg-slate-50/70 align-top">
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          aria-label={`Inspect incident ${item.seq_id}`}
                          onClick={() => setExpandedId(isOpen ? null : item.id)}
                          className="text-slate-500 hover:text-slate-900"
                        >
                          {isOpen ? (
                            <ChevronDown className="w-4 h-4" />
                          ) : (
                            <ChevronRight className="w-4 h-4" />
                          )}
                        </button>
                      </td>
                      <td className="px-4 py-3">
                        <DecisionBadge value={item.severity} />
                      </td>
                      <td className="px-4 py-3" colSpan={isOpen ? 4 : 1}>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                            {formatTimestamp(item.timestamp)}
                          </span>
                          {isOpen && (
                            <div className="flex items-center gap-2">
                              <ShieldAlert className="w-3.5 h-3.5 text-red-600" />
                              <span className="font-mono text-xs font-semibold text-slate-900">
                                {item.category} ({item.event_type})
                              </span>
                            </div>
                          )}
                        </div>
                        {isOpen && (
                          <div className="mt-3 space-y-2 text-xs font-mono">
                            <div className="bg-slate-50 border border-slate-200 rounded p-2.5 space-y-1">
                              <div>seq_id: #{item.seq_id} &bull; trace_id: {item.trace_id}</div>
                              <div>actor: {item.actor_id ?? "unauth"} &bull; tool: {item.tool_name ?? "—"}</div>
                              <div>rules: {item.matched_rule_ids.join(", ") || "—"}</div>
                            </div>
                            {item.agent_id && (
                              <div className="bg-red-50 border border-red-200 rounded p-2.5 space-y-2">
                                <div className="font-semibold text-red-900">
                                  SOC Emergency Containment (Suspend + Revoke All Keys + Reject Pending HITL)
                                </div>
                                <div className="flex flex-wrap gap-2">
                                  <input
                                    type="text"
                                    value={containReason}
                                    onChange={(e) => setContainReason(e.target.value)}
                                    placeholder="Containment reason (min 5 chars)..."
                                    className="flex-1 min-w-[200px] px-2.5 py-1.5 text-xs font-sans bg-white border border-red-300 rounded"
                                  />
                                  <button
                                    type="button"
                                    disabled={containingAgentId === item.agent_id}
                                    onClick={() => void handleContainAgent(item.agent_id!)}
                                    className="px-3 py-1.5 text-xs font-sans font-medium bg-red-700 text-white rounded hover:bg-red-800 disabled:opacity-50"
                                  >
                                    {containingAgentId === item.agent_id
                                      ? "Containing..."
                                      : "Contain Agent"}
                                  </button>
                                </div>
                              </div>
                            )}
                            <pre className="bg-slate-950 text-slate-100 rounded p-3 overflow-x-auto">
                              {JSON.stringify(item.redacted_payload, null, 2)}
                            </pre>
                          </div>
                        )}
                      </td>
                      {!isOpen && (
                        <>
                          <td className="px-4 py-3">
                            <div className="text-xs font-semibold text-slate-900">
                              {item.category}
                            </div>
                            <div className="font-mono text-[11px] text-slate-500">
                              {item.event_type}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-slate-700">
                            {item.actor_id ?? "unauth"}
                            {item.tool_name ? ` -> ${item.tool_name}` : ""}
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-slate-600">
                            {item.matched_rule_ids.join(", ") || "—"}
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
