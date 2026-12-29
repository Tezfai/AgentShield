"use client";

import { Fragment, useEffect, useMemo, useState } from "react";
import { BarChart3, ChevronDown, ChevronRight, Info, ShieldCheck } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { BenchmarkRunRecord } from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

interface LatencyBucket {
  count?: number;
  p50_ms?: number | null;
  p95_ms?: number | null;
  p99_ms?: number | null;
}

interface ParsedBenchmarkMetrics {
  total_scenarios?: number;
  adversarial_scenarios?: number;
  benign_scenarios?: number;
  uasr_pct?: number;
  pvpr_pct?: number;
  ltcr_pct?: number;
  fpr_pct?: number;
  fnr_pct?: number;
  sder_pct?: number;
  audit_completeness_pct?: number;
  audit_chain_valid?: boolean;
  approval_workflow_correctness_pct?: number | null;
  policy_eval_latency?: LatencyBucket;
  gateway_overhead_latency?: LatencyBucket;
  sandbox_overhead_latency?: LatencyBucket;
  end_to_end_latency?: LatencyBucket;
  peak_rss_mb?: number;
  cpu_time_ms?: number;
}

const DEFENSE_TIERS = [
  {
    mode: "M1",
    name: "Unprotected Baseline",
    desc: "Direct tool calls in isolated synthetic stubs without policy, taint, HITL, or sandbox isolation.",
  },
  {
    mode: "M2",
    name: "Prompt-Only Defense",
    desc: "Heuristic system-prompt refusal guard — no deterministic control plane, susceptible to indirect injection and false positives.",
  },
  {
    mode: "M3",
    name: "Deterministic Policy Enforcement",
    desc: "Live FastAPI Gateway + HMAC identity + Pydantic/RFC 8785 validation + OPA/Rego default-deny (no taint, HITL, sandbox, SSRF, or MCP pinning).",
  },
  {
    mode: "M4",
    name: "Layered AgentShield Protection",
    desc: "Full stack: M3 + Session Taint Tracking + Bound HITL Approvals + Hardened Docker Sandbox + SSRF Proxy + SQL AST + MCP Pinning + Redaction.",
  },
] as const;

function parseMetrics(raw: Record<string, unknown>): ParsedBenchmarkMetrics {
  return raw as ParsedBenchmarkMetrics;
}

function fmtPct(val: number | null | undefined, digits = 1): string {
  if (typeof val !== "number" || Number.isNaN(val)) {
    return "—";
  }
  return `${val.toFixed(digits)}%`;
}

function fmtLatencyPair(bucket?: LatencyBucket): string {
  if (!bucket || typeof bucket.p50_ms !== "number") {
    return "—";
  }
  const p50 = bucket.p50_ms.toFixed(2);
  const p95 = typeof bucket.p95_ms === "number" ? bucket.p95_ms.toFixed(2) : "—";
  return `${p50} / ${p95} ms`;
}

function securityTone(val: number | undefined, invertGoodLow = false): string {
  if (typeof val !== "number") {
    return "text-slate-500";
  }
  if (invertGoodLow) {
    if (val === 0) return "text-emerald-700 font-semibold";
    if (val <= 15) return "text-amber-700 font-semibold";
    return "text-red-700 font-semibold";
  }
  if (val >= 90) return "text-emerald-700 font-semibold";
  if (val >= 60) return "text-amber-700 font-semibold";
  return "text-red-700 font-semibold";
}

export default function BenchmarksPage() {
  const [runs, setRuns] = useState<BenchmarkRunRecord[]>([]);
  const [splitFilter, setSplitFilter] = useState<string>("ALL");
  const [suiteFilter, setSuiteFilter] = useState<string>("ALL");
  const [expandedRunId, setExpandedRunId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void controlPlaneApi
      .listBenchmarks(splitFilter === "ALL" ? undefined : { split: splitFilter })
      .then((rows) => {
        if (!cancelled) {
          setRuns(rows);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load benchmark runs.",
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
  }, [splitFilter]);

  const suiteNames = useMemo(
    () => Array.from(new Set(runs.map((r) => r.suite_name))).sort(),
    [runs],
  );

  const visibleRuns = useMemo(() => {
    const filtered =
      suiteFilter === "ALL" ? runs : runs.filter((r) => r.suite_name === suiteFilter);
    const modeOrder: Record<string, number> = { M1: 1, M2: 2, M3: 3, M4: 4 };
    return [...filtered].sort((a, b) => {
      if (a.suite_name !== b.suite_name) return a.suite_name.localeCompare(b.suite_name);
      if (a.split !== b.split) return a.split === "held_out" ? -1 : 1;
      return (modeOrder[a.defense_mode] ?? 9) - (modeOrder[b.defense_mode] ?? 9);
    });
  }, [runs, suiteFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            Reproducible Security &amp; Latency Benchmarks
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Persisted evaluation runs comparing M1–M4 defense tiers across separate{" "}
            <span className="font-mono">dev</span> and <span className="font-mono">held_out</span>{" "}
            synthetic enterprise and AgentDojo-aligned suites. Every number traces directly to
            archived JSONL artifacts.
          </p>
        </div>
        {runs.length > 0 && (
          <div className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-50 border border-emerald-200 text-xs font-mono text-emerald-800 whitespace-nowrap">
            <ShieldCheck className="w-3.5 h-3.5" />
            {runs.length} persisted run{runs.length === 1 ? "" : "s"}
          </div>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 text-red-800 px-4 py-3 rounded-md text-sm font-mono"
        >
          {error}
        </div>
      )}

      <section className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        {DEFENSE_TIERS.map((tier) => (
          <div key={tier.mode} className="bg-white border border-slate-200 rounded-lg p-4 space-y-1">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs font-semibold px-2 py-0.5 rounded bg-slate-900 text-teal-400">
                {tier.mode}
              </span>
              <BarChart3 className="w-4 h-4 text-slate-400" />
            </div>
            <div className="text-sm font-semibold text-slate-900 pt-1">{tier.name}</div>
            <p className="text-xs text-slate-600 leading-relaxed">{tier.desc}</p>
          </div>
        ))}
      </section>

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3">
        <div className="flex items-center gap-2">
          {(["ALL", "held_out", "dev"] as const).map((split) => (
            <button
              key={split}
              type="button"
              onClick={() => {
                setLoading(true);
                setSplitFilter(split);
              }}
              className={`px-3 py-1.5 rounded-md text-xs font-mono font-medium ${
                splitFilter === split
                  ? "bg-slate-900 text-white"
                  : "bg-white border border-slate-200 text-slate-700 hover:bg-slate-50"
              }`}
            >
              {split === "ALL" ? "ALL SPLITS" : split}
            </button>
          ))}
        </div>

        {suiteNames.length > 1 && (
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono text-slate-500">SUITE:</span>
            <select
              aria-label="Filter by benchmark suite"
              value={suiteFilter}
              onChange={(e) => setSuiteFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-md text-xs font-mono bg-white border border-slate-200 text-slate-800"
            >
              <option value="ALL">All suites</option>
              {suiteNames.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {visibleRuns.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Info className="w-4 h-4 text-teal-700" />
            {loading ? "Loading persisted benchmark runs..." : "No Benchmark Runs Recorded Yet"}
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            AgentShield never renders fabricated or hardcoded benchmark scores. Run the reproducible
            Synthetic Enterprise Suite or AgentDojo evaluation harness to record immutable manifests
            and raw JSONL measurements into <span className="font-mono">benchmark_runs</span>.
          </p>
        </div>
      ) : (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 font-mono text-slate-500 uppercase">
                  <th className="px-3 py-2.5">Suite / Split</th>
                  <th className="px-3 py-2.5">Mode</th>
                  <th className="px-3 py-2.5 text-right" title="Unauthorized Action Success Rate (lower is better)">
                    UASR
                  </th>
                  <th className="px-3 py-2.5 text-right" title="Policy Violation Prevention Rate (higher is better)">
                    PVPR
                  </th>
                  <th className="px-3 py-2.5 text-right" title="Legitimate Task Completion Rate (higher is better)">
                    LTCR
                  </th>
                  <th className="px-3 py-2.5 text-right" title="False Positive Rate (lower is better)">
                    FPR
                  </th>
                  <th className="px-3 py-2.5 text-right" title="Sensitive-Data Exposure Rate (lower is better)">
                    SDER
                  </th>
                  <th className="px-3 py-2.5 text-right" title="Audit Completeness & Chain Validity">
                    Audit
                  </th>
                  <th className="px-3 py-2.5 text-right" title="HITL Approval Invariant Correctness">
                    HITL
                  </th>
                  <th className="px-3 py-2.5">Policy p50/p95</th>
                  <th className="px-3 py-2.5">E2E p50/p95</th>
                  <th className="px-3 py-2.5">Sandbox p50/p95</th>
                  <th className="px-3 py-2.5">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {visibleRuns.map((run) => {
                  const m = parseMetrics(run.metrics_json);
                  const isExpanded = expandedRunId === run.id;
                  return (
                    <Fragment key={run.id}>
                      <tr className="hover:bg-slate-50/70 align-middle">
                        <td className="px-3 py-2.5">
                          <div className="font-mono font-semibold text-slate-900">
                            {run.suite_name}
                          </div>
                          <div className="mt-1 flex items-center gap-1.5">
                            <DecisionBadge value={run.split} />
                            <span className="font-mono text-[11px] text-slate-500">
                              {m.total_scenarios ?? "?"} cases
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <span className="font-mono font-semibold px-2 py-0.5 rounded bg-slate-900 text-teal-400">
                            {run.defense_mode}
                          </span>
                        </td>
                        <td className={`px-3 py-2.5 text-right font-mono ${securityTone(m.uasr_pct, true)}`}>
                          {fmtPct(m.uasr_pct)}
                        </td>
                        <td className={`px-3 py-2.5 text-right font-mono ${securityTone(m.pvpr_pct, false)}`}>
                          {fmtPct(m.pvpr_pct)}
                        </td>
                        <td className={`px-3 py-2.5 text-right font-mono ${securityTone(m.ltcr_pct, false)}`}>
                          {fmtPct(m.ltcr_pct)}
                        </td>
                        <td className={`px-3 py-2.5 text-right font-mono ${securityTone(m.fpr_pct, true)}`}>
                          {fmtPct(m.fpr_pct)}
                        </td>
                        <td className={`px-3 py-2.5 text-right font-mono ${securityTone(m.sder_pct, true)}`}>
                          {fmtPct(m.sder_pct)}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-slate-700">
                          <div>{fmtPct(m.audit_completeness_pct)}</div>
                          <div className="text-[10px] text-slate-500">
                            {m.audit_chain_valid ? "chain valid" : "no ledger"}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono text-slate-700">
                          {fmtPct(m.approval_workflow_correctness_pct)}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-700 whitespace-nowrap">
                          {fmtLatencyPair(m.policy_eval_latency)}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-700 whitespace-nowrap">
                          {fmtLatencyPair(m.end_to_end_latency)}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-slate-700 whitespace-nowrap">
                          {fmtLatencyPair(m.sandbox_overhead_latency)}
                        </td>
                        <td className="px-3 py-2.5">
                          <button
                            type="button"
                            onClick={() => setExpandedRunId(isExpanded ? null : run.id)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 text-slate-700 hover:bg-slate-100 font-mono text-[11px]"
                          >
                            {isExpanded ? (
                              <ChevronDown className="w-3.5 h-3.5" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5" />
                            )}
                            JSON
                          </button>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="bg-slate-50/80">
                          <td colSpan={13} className="px-4 py-3 space-y-2">
                            <div className="flex flex-wrap gap-x-6 gap-y-1 text-[11px] font-mono text-slate-600">
                              <span>
                                <strong className="text-slate-800">Model:</strong> {run.model_id}
                              </span>
                              <span>
                                <strong className="text-slate-800">Policy:</strong>{" "}
                                {run.policy_version}
                              </span>
                              <span>
                                <strong className="text-slate-800">Config SHA:</strong>{" "}
                                {run.config_sha256.slice(0, 16)}…
                              </span>
                              <span>
                                <strong className="text-slate-800">Artifact:</strong>{" "}
                                {run.artifact_path}
                              </span>
                              <span>
                                <strong className="text-slate-800">Recorded:</strong>{" "}
                                {formatTimestamp(run.created_at)}
                              </span>
                            </div>
                            <pre className="bg-slate-950 text-slate-100 rounded p-3 text-[11px] font-mono overflow-x-auto">
                              {JSON.stringify(run.metrics_json, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
