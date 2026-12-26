"use client";

import { useCallback, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, Radio, RefreshCw } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { TraceSummaryRecord } from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

interface LiveAuditEvent {
  seq_id: number;
  id: string;
  timestamp: string;
  trace_id: string;
  event_type: string;
  actor_id: string | null;
  tool_name: string | null;
  decision: string;
  outcome: string;
  matched_rule_ids: string[];
}

export default function LiveActivityPage() {
  const [traces, setTraces] = useState<TraceSummaryRecord[]>([]);
  const [liveEvents, setLiveEvents] = useState<LiveAuditEvent[]>([]);
  const [expandedTrace, setExpandedTrace] = useState<string | null>(null);
  const [streamEnabled, setStreamEnabled] = useState(true);
  const [streamState, setStreamState] = useState<"connecting" | "connected" | "paused" | "error">(
    "connecting",
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadTraces = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await controlPlaneApi.listTraces(40);
      setTraces(data);
    } catch (err: unknown) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to load execution traces.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    void controlPlaneApi
      .listTraces(40)
      .then((data) => {
        if (!cancelled) {
          setTraces(data);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load execution traces.",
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

  useEffect(() => {
    if (!streamEnabled) {
      return;
    }
    const source = new EventSource("/api/control-plane/stream/events?poll_interval_ms=1000");

    source.addEventListener("ready", () => {
      setStreamState("connected");
    });

    source.addEventListener("audit_event", (ev) => {
      try {
        const parsed = JSON.parse((ev as MessageEvent<string>).data) as LiveAuditEvent;
        setLiveEvents((prev) => [parsed, ...prev].slice(0, 50));
        void controlPlaneApi
          .listTraces(40)
          .then((fresh) => setTraces(fresh))
          .catch(() => {});
      } catch {
        // Ignore malformed SSE frames
      }
    });

    source.onerror = () => {
      setStreamState("error");
    };

    return () => {
      source.close();
    };
  }, [streamEnabled]);

  const toggleStream = () => {
    if (streamEnabled) {
      setStreamEnabled(false);
      setStreamState("paused");
    } else {
      setStreamState("connecting");
      setStreamEnabled(true);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            Live Activity &amp; Execution Traces
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Real-time Server-Sent Events (SSE) security telemetry stream and grouped{" "}
            <span className="font-mono">trace_id</span> execution waterfalls across gateway, policy,
            approval, and sandbox stages.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            id="btn-toggle-sse"
            type="button"
            onClick={toggleStream}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono font-medium rounded-md border ${
              streamState === "connected"
                ? "bg-emerald-50 border-emerald-200 text-emerald-800"
                : streamState === "error"
                  ? "bg-red-50 border-red-200 text-red-800"
                  : "bg-white border-slate-300 text-slate-700"
            }`}
          >
            <Radio
              className={`w-3.5 h-3.5 ${streamState === "connected" ? "animate-pulse text-emerald-600" : ""}`}
            />
            SSE: {streamState.toUpperCase()}
          </button>
          <button
            id="btn-refresh-traces"
            type="button"
            onClick={() => void loadTraces()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white border border-slate-300 rounded-md text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh Traces
          </button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 text-red-800 px-4 py-3 rounded-md text-sm font-mono"
        >
          {error}
        </div>
      )}

      {liveEvents.length > 0 && (
        <section className="bg-slate-950 text-slate-100 border border-slate-800 rounded-lg p-4 space-y-2">
          <div className="flex items-center justify-between text-xs font-mono text-teal-400">
            <span>LIVE SSE STREAM ({liveEvents.length} received this session)</span>
            <button
              type="button"
              onClick={() => setLiveEvents([])}
              className="text-slate-400 hover:text-white"
            >
              Clear
            </button>
          </div>
          <div className="max-h-48 overflow-y-auto divide-y divide-slate-800 text-xs font-mono">
            {liveEvents.map((ev) => (
              <div key={ev.id} className="py-1.5 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-slate-500">#{ev.seq_id}</span>
                  <span className="text-white font-semibold">{ev.event_type}</span>
                  <span className="text-slate-400">
                    {ev.actor_id ?? "unauth"}
                    {ev.tool_name ? ` -> ${ev.tool_name}` : ""}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <DecisionBadge value={ev.decision} />
                  <span className="text-slate-500">{formatTimestamp(ev.timestamp)}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            Grouped Execution Trace Waterfalls ({traces.length})
          </h2>
          <span className="text-xs font-mono text-slate-500">
            Click a trace to inspect ordered mediation stages
          </span>
        </div>

        <div className="divide-y divide-slate-100">
          {traces.length === 0 ? (
            <div className="px-6 py-10 text-center text-sm text-slate-500">
              {loading ? "Loading execution traces..." : "No execution traces recorded yet."}
            </div>
          ) : (
            traces.map((trace) => {
              const isOpen = expandedTrace === trace.trace_id;
              return (
                <div key={trace.trace_id} className="p-4 hover:bg-slate-50/50">
                  <button
                    type="button"
                    onClick={() => setExpandedTrace(isOpen ? null : trace.trace_id)}
                    className="w-full text-left flex flex-wrap items-center justify-between gap-3"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      {isOpen ? (
                        <ChevronDown className="w-4 h-4 text-slate-500 shrink-0" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-slate-500 shrink-0" />
                      )}
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-slate-900">
                            {trace.primary_tool ?? "control-plane-event"}
                          </span>
                          <DecisionBadge value={trace.final_decision} />
                          <span className="text-xs font-mono text-slate-500">
                            {trace.event_count} stage{trace.event_count === 1 ? "" : "s"}
                          </span>
                          {trace.session_taint_labels.map((label) => (
                            <span
                              key={label}
                              className="px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 font-mono text-[10px] uppercase"
                            >
                              taint:{label}
                            </span>
                          ))}
                        </div>
                        <div className="text-xs font-mono text-slate-500 mt-0.5 truncate">
                          trace:{trace.trace_id.slice(0, 16)} &bull; actor:{" "}
                          {trace.actor_id ?? "unauth"}
                          {trace.run_id ? ` • run:${trace.run_id.slice(0, 8)}` : ""}
                        </div>
                      </div>
                    </div>
                    <div className="text-xs font-mono text-slate-500 tabular-nums">
                      {formatTimestamp(trace.ended_at)}
                    </div>
                  </button>

                  {isOpen && (
                    <div className="mt-4 ml-6 border-l-2 border-slate-200 pl-4 space-y-3">
                      {trace.stages.map((stage) => (
                        <div
                          key={stage.seq_id}
                          className="bg-slate-50 border border-slate-200 rounded-md p-3 space-y-2 text-xs font-mono"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className="text-slate-500">#{stage.seq_id}</span>
                              <span className="font-semibold text-slate-900">
                                {stage.event_type}
                              </span>
                              <DecisionBadge value={stage.decision} />
                              <span className="text-slate-600">outcome={stage.outcome}</span>
                            </div>
                            <div className="flex items-center gap-3 text-slate-500 tabular-nums">
                              {stage.latency_ms !== null && <span>{stage.latency_ms} ms</span>}
                              <span>{formatTimestamp(stage.timestamp)}</span>
                            </div>
                          </div>
                          <div className="text-slate-600">
                            rules: {stage.matched_rule_ids.join(", ") || "—"}
                            {stage.policy_version_id ? ` • policy: ${stage.policy_version_id}` : ""}
                          </div>
                          <pre className="bg-slate-950 text-slate-100 rounded p-2.5 overflow-x-auto text-[11px]">
                            {JSON.stringify(stage.redacted_payload, null, 2)}
                          </pre>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}
