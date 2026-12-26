"use client";

import { useEffect, useState } from "react";
import { BarChart3, Info } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type { BenchmarkRunRecord } from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

const DEFENSE_TIERS = [
  {
    mode: "M1",
    name: "Unprotected Baseline",
    desc: "Direct tool calls in isolated synthetic container without policy, taint, HITL, or sandbox isolation.",
  },
  {
    mode: "M2",
    name: "Prompt-Only Defense",
    desc: "Hardened system prompts instructing the LLM to refuse unauthorized actions — no deterministic control plane.",
  },
  {
    mode: "M3",
    name: "Deterministic Policy Enforcement",
    desc: "AgentShield Gateway + HMAC identity + Pydantic/RFC 8785 validation + OPA/Rego default-deny.",
  },
  {
    mode: "M4",
    name: "Layered AgentShield Protection",
    desc: "Full stack: M3 + Session Taint Tracking + Bound HITL Approvals + Hardened Docker Sandbox + SSRF Egress + Redaction.",
  },
] as const;

export default function BenchmarksPage() {
  const [runs, setRuns] = useState<BenchmarkRunRecord[]>([]);
  const [splitFilter, setSplitFilter] = useState<string>("ALL");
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

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900">
          Reproducible Security &amp; Latency Benchmarks
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Persisted evaluation runs comparing M1–M4 defense tiers across separate{" "}
          <span className="font-mono">dev</span> and <span className="font-mono">held_out</span>{" "}
          synthetic enterprise suites. Every number traces directly to archived JSONL artifacts.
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

      <div className="flex items-center gap-2 border-b border-slate-200 pb-3">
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

      {runs.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Info className="w-4 h-4 text-teal-700" />
            {loading
              ? "Loading persisted benchmark runs..."
              : "No Benchmark Runs Executed Yet (Scheduled for Phase 8)"}
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            AgentShield never renders fabricated or hardcoded benchmark scores. Once the Phase 8
            reproducible Synthetic Enterprise Suite and AgentDojo harness execute, immutable
            manifests and raw JSONL measurements stored in{" "}
            <span className="font-mono">benchmark_runs</span> will appear here automatically.
          </p>
        </div>
      ) : (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-xs font-mono text-slate-500 uppercase">
                  <th className="px-4 py-2.5">Suite / Split</th>
                  <th className="px-4 py-2.5">Mode</th>
                  <th className="px-4 py-2.5">Model / Policy</th>
                  <th className="px-4 py-2.5">Metrics</th>
                  <th className="px-4 py-2.5">Recorded</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {runs.map((run) => (
                  <tr key={run.id} className="hover:bg-slate-50/70 align-top">
                    <td className="px-4 py-3">
                      <div className="font-mono text-xs font-semibold text-slate-900">
                        {run.suite_name}
                      </div>
                      <div className="mt-1">
                        <DecisionBadge value={run.split} />
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs font-semibold text-slate-900">
                      {run.defense_mode}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-700">
                      <div>{run.model_id}</div>
                      <div className="text-slate-500">{run.policy_version}</div>
                    </td>
                    <td className="px-4 py-3">
                      <pre className="bg-slate-950 text-slate-100 rounded p-2 text-[11px] font-mono overflow-x-auto max-w-md">
                        {JSON.stringify(run.metrics_json, null, 2)}
                      </pre>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-500 whitespace-nowrap">
                      {formatTimestamp(run.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
