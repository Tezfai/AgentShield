"use client";

import { useEffect, useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { ToolRecord } from "@/lib/types";
import { DecisionBadge } from "@/components/Badges";

export default function ToolsPage() {
  const [tools, setTools] = useState<ToolRecord[]>([]);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void controlPlaneApi
      .listTools()
      .then((data) => {
        if (!cancelled) {
          setTools(data);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load tool registry.",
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

  async function handleToggleEnabled(tool: ToolRecord) {
    setTogglingId(tool.id);
    setError(null);
    try {
      const updated = await controlPlaneApi.updateToolEnabled(tool.id, !tool.enabled);
      setTools((prev) => prev.map((t) => (t.id === updated.id ? updated : t)));
    } catch (err: unknown) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to update tool status.",
      );
    } finally {
      setTogglingId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900">Tool Registry</h1>
        <p className="text-sm text-slate-600 mt-1">
          All callable actions registered in AgentShield with pinned SHA-256 manifests, risk tiers,
          sandbox profiles, strict Pydantic JSON schemas, and instant kill-switch controls.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 text-red-800 px-4 py-3 rounded-md text-sm font-mono"
        >
          {error}
        </div>
      )}

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-xs font-mono text-slate-500 uppercase">
                <th className="px-4 py-2.5 w-8" />
                <th className="px-4 py-2.5">Tool &amp; Version</th>
                <th className="px-4 py-2.5">Risk Tier</th>
                <th className="px-4 py-2.5">Side Effect</th>
                <th className="px-4 py-2.5">Transport</th>
                <th className="px-4 py-2.5">Manifest SHA-256</th>
                <th className="px-4 py-2.5">State / Kill-Switch</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {tools.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    {loading ? "Loading registered tools..." : "No tools registered."}
                  </td>
                </tr>
              ) : (
                tools.map((tool) => {
                  const isOpen = expandedId === tool.id;
                  const busy = togglingId === tool.id;
                  return (
                    <tr key={tool.id} className="hover:bg-slate-50/70 align-top">
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          aria-label={`Toggle schemas for ${tool.name}`}
                          onClick={() => setExpandedId(isOpen ? null : tool.id)}
                          className="text-slate-500 hover:text-slate-900"
                        >
                          {isOpen ? (
                            <ChevronDown className="w-4 h-4" />
                          ) : (
                            <ChevronRight className="w-4 h-4" />
                          )}
                        </button>
                      </td>
                      <td className="px-4 py-3" colSpan={isOpen ? 6 : 1}>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="font-mono font-semibold text-slate-900">
                              {tool.name}
                            </span>
                            <span className="ml-2 font-mono text-xs text-slate-500">
                              v{tool.version}
                            </span>
                            <div className="text-xs text-slate-600 mt-0.5">{tool.description}</div>
                          </div>
                          {isOpen && (
                            <div className="flex items-center gap-2">
                              <DecisionBadge value={tool.risk_tier} />
                              <DecisionBadge value={tool.side_effect_type} />
                              <DecisionBadge value={tool.enabled ? "ACTIVE" : "REVOKED"} />
                            </div>
                          )}
                        </div>
                        {isOpen && (
                          <div className="mt-4 grid grid-cols-1 lg:grid-cols-2 gap-4">
                            <div>
                              <div className="text-xs font-mono font-medium text-slate-500 mb-1">
                                INPUT JSON SCHEMA (extra=&quot;forbid&quot;)
                              </div>
                              <pre className="bg-slate-950 text-slate-100 rounded-md p-3 text-xs font-mono overflow-x-auto">
                                {JSON.stringify(tool.input_schema, null, 2)}
                              </pre>
                            </div>
                            <div>
                              <div className="text-xs font-mono font-medium text-slate-500 mb-1">
                                OUTPUT JSON SCHEMA
                              </div>
                              <pre className="bg-slate-950 text-slate-100 rounded-md p-3 text-xs font-mono overflow-x-auto">
                                {JSON.stringify(tool.output_schema, null, 2)}
                              </pre>
                            </div>
                          </div>
                        )}
                      </td>
                      {!isOpen && (
                        <>
                          <td className="px-4 py-3">
                            <DecisionBadge value={tool.risk_tier} />
                          </td>
                          <td className="px-4 py-3">
                            <DecisionBadge value={tool.side_effect_type} />
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-slate-700">
                            {tool.transport} ({tool.sandbox_profile})
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-slate-500">
                            {tool.manifest_sha256.slice(0, 16)}…
                          </td>
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-2">
                              <DecisionBadge value={tool.enabled ? "ACTIVE" : "REVOKED"} />
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => void handleToggleEnabled(tool)}
                                className={`px-2 py-0.5 rounded text-[11px] font-medium border disabled:opacity-50 ${
                                  tool.enabled
                                    ? "border-red-200 bg-red-50 text-red-700 hover:bg-red-100"
                                    : "border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                                }`}
                              >
                                {busy ? "..." : tool.enabled ? "Disable" : "Enable"}
                              </button>
                            </div>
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
