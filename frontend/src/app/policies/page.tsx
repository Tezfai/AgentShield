"use client";

import { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  GitCompareArrows,
  Play,
  RotateCcw,
  Save,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type {
  AgentRecord,
  PolicyGuardrailsReport,
  PolicySimulateResponse,
  PolicyVersionRecord,
  ToolRecord,
} from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";
import { PolicyDiffViewer } from "@/components/PolicyDiffViewer";

const DEFAULT_ARGS_BY_TOOL: Record<string, string> = {
  AddNumbers: JSON.stringify({ a: 100, b: 25 }, null, 2),
  LookupCatalog: JSON.stringify({ category: "security", limit: 5 }, null, 2),
  DeleteSyntheticRecord: JSON.stringify(
    { record_id: "REC-001", reason: "Policy simulation check" },
    null,
    2,
  ),
  ReadSyntheticConfidentialHR: JSON.stringify({ employee_code: "EMP-1001" }, null, 2),
  MockExternalWebhook: JSON.stringify(
    { target_host: "hooks.synthetic.example", message: "status check" },
    null,
    2,
  ),
  RunSandboxedPython: JSON.stringify(
    { code: "result = 2 + 2", context: {}, timeout_ms: 3000 },
    null,
    2,
  ),
  FetchAllowlistedURL: JSON.stringify({ url: "https://safe.allowed.example/ok" }, null, 2),
  QuerySyntheticFinanceSQL: JSON.stringify(
    { sql: "SELECT invoice_code, amount_cents FROM synthetic_finance_records LIMIT 5" },
    null,
    2,
  ),
};

export default function PoliciesPage() {
  const [policies, setPolicies] = useState<PolicyVersionRecord[]>([]);
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [tools, setTools] = useState<ToolRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  // Draft Editor & Version Diff State
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>("");
  const [diffBaseId, setDiffBaseId] = useState<string>("");
  const [showDiff, setShowDiff] = useState(false);
  const [draftName, setDraftName] = useState("custom-policy-draft");
  const [draftDescription, setDraftDescription] = useState("Updated Rego v1 policy draft");
  const [editorSource, setEditorSource] = useState("");
  const [savingDraft, setSavingDraft] = useState(false);

  // Security Guardrails Verification State (8 non-negotiable invariants)
  const [verifyingGuardrails, setVerifyingGuardrails] = useState(false);
  const [guardrailReport, setGuardrailReport] = useState<PolicyGuardrailsReport | null>(null);

  // Policy Simulator State
  const [simAgentId, setSimAgentId] = useState("");
  const [simParentAgentId, setSimParentAgentId] = useState("");
  const [simDelegationDepth, setSimDelegationDepth] = useState(1);
  const [simToolName, setSimToolName] = useState("AddNumbers");
  const [simArgsJson, setSimArgsJson] = useState(DEFAULT_ARGS_BY_TOOL.AddNumbers);
  const [simTaints, setSimTaints] = useState<string[]>([]);
  const [simTarget, setSimTarget] = useState<"active" | "editor">("active");
  const [simulating, setSimulating] = useState(false);
  const [simResult, setSimResult] = useState<PolicySimulateResponse | null>(null);

  const fetchAll = useCallback(async () => {
    const [policyList, agentList, toolList] = await Promise.all([
      controlPlaneApi.listPolicies(),
      controlPlaneApi.listAgents(),
      controlPlaneApi.listTools(),
    ]);
    return { policyList, agentList, toolList };
  }, []);

  const applyLoaded = useCallback(
    (
      policyList: PolicyVersionRecord[],
      agentList: AgentRecord[],
      toolList: ToolRecord[],
      initializeEditor: boolean,
    ) => {
      setPolicies(policyList);
      setAgents(agentList);
      setTools(toolList);
      if (initializeEditor && policyList.length > 0) {
        const active = policyList.find((p) => p.status === "active") ?? policyList[0];
        setSelectedPolicyId(active.id);
        setDiffBaseId(active.id);
        setEditorSource(active.rego_source);
      }
      if (initializeEditor && agentList.length > 0) {
        setSimAgentId(agentList[0].id);
      }
    },
    [],
  );

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { policyList, agentList, toolList } = await fetchAll();
      applyLoaded(policyList, agentList, toolList, false);
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to load policies.",
      );
    } finally {
      setLoading(false);
    }
  }, [applyLoaded, fetchAll]);

  useEffect(() => {
    let cancelled = false;
    void fetchAll()
      .then(({ policyList, agentList, toolList }) => {
        if (!cancelled) {
          applyLoaded(policyList, agentList, toolList, true);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load policies.",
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
  }, [applyLoaded, fetchAll]);

  const handleSelectVersion = (policy: PolicyVersionRecord) => {
    setSelectedPolicyId(policy.id);
    setEditorSource(policy.rego_source);
    setDraftName(`${policy.name}-next`);
  };

  const handleSaveDraft = async () => {
    setSavingDraft(true);
    setError(null);
    setStatusMessage(null);
    try {
      const created = await controlPlaneApi.createPolicyDraft({
        name: draftName.trim() || "policy-draft",
        description: draftDescription.trim(),
        rego_source: editorSource,
      });
      setStatusMessage(
        `Compiled and saved immutable draft ${created.version_label} (${created.name}).`,
      );
      await loadAll();
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to validate and save policy draft.",
      );
    } finally {
      setSavingDraft(false);
    }
  };

  const handleActivate = async (policy: PolicyVersionRecord) => {
    setError(null);
    setStatusMessage(null);
    try {
      const activated = await controlPlaneApi.activatePolicy(policy.id);
      setStatusMessage(
        `Activated ${activated.version_label} in OPA and archived prior version atomically.`,
      );
      await loadAll();
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to activate policy version.",
      );
    }
  };

  const handleToolChange = (nextTool: string) => {
    setSimToolName(nextTool);
    if (DEFAULT_ARGS_BY_TOOL[nextTool]) {
      setSimArgsJson(DEFAULT_ARGS_BY_TOOL[nextTool]);
    }
  };

  const toggleTaint = (label: string) => {
    setSimTaints((prev) =>
      prev.includes(label) ? prev.filter((item) => item !== label) : [...prev, label],
    );
  };

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!simAgentId) {
      setError("Provision at least one agent on the Agents page before running a simulation.");
      return;
    }
    setSimulating(true);
    setError(null);
    setSimResult(null);
    try {
      let parsedArgs: Record<string, unknown>;
      try {
        parsedArgs = JSON.parse(simArgsJson) as Record<string, unknown>;
      } catch {
        setError("Simulation arguments must be valid JSON.");
        setSimulating(false);
        return;
      }

      const result = await controlPlaneApi.simulatePolicy({
        agent_id: simAgentId,
        tool_name: simToolName,
        arguments: parsedArgs,
        session_taint_labels: simTaints,
        delegation_parent_agent_id: simParentAgentId || null,
        delegation_depth: simParentAgentId ? simDelegationDepth : 1,
        rego_source: simTarget === "editor" ? editorSource : null,
      });
      setSimResult(result);
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Policy simulation failed.",
      );
    } finally {
      setSimulating(false);
    }
  };

  const handleVerifyGuardrails = async (mode: "active" | "editor") => {
    setVerifyingGuardrails(true);
    setError(null);
    setStatusMessage(null);
    try {
      const report = await controlPlaneApi.verifyPolicyGuardrails(
        mode === "editor" ? { rego_source: editorSource } : {},
      );
      setGuardrailReport(report);
      if (report.all_passed) {
        setStatusMessage(
          `All ${report.passed_count}/${report.total_count} mandatory security guardrails passed against ${report.evaluated_source} (${report.total_latency_ms}ms).`,
        );
      } else {
        setError(
          `GUARDRAIL_VIOLATION: ${report.failed_count}/${report.total_count} security invariant(s) failed against ${report.evaluated_source}. Do not activate this policy until resolved.`,
        );
      }
    } catch (err: unknown) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Security guardrail verification failed.",
      );
    } finally {
      setVerifyingGuardrails(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900">
          Deterministic Policies &amp; Simulator
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Immutable OPA/Rego policy bundles with compile-time validation, atomic activation/rollback,
          and isolated dry-run evaluation.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 text-red-800 px-4 py-3 rounded-md text-sm font-mono whitespace-pre-wrap"
        >
          {error}
        </div>
      )}

      {statusMessage && (
        <div className="bg-emerald-50 border border-emerald-200 text-emerald-900 px-4 py-3 rounded-md text-sm flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
          <span>{statusMessage}</span>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <section className="xl:col-span-7 space-y-4">
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200">
              <h2 className="text-sm font-semibold text-slate-900">
                Immutable Policy Versions ({policies.length})
              </h2>
            </div>
            <div className="divide-y divide-slate-100 max-h-60 overflow-y-auto">
              {policies.length === 0 ? (
                <div className="px-4 py-6 text-sm text-slate-500 text-center">
                  {loading ? "Loading policy bundles..." : "No policy versions found."}
                </div>
              ) : (
                policies.map((p) => (
                  <div
                    key={p.id}
                    className={`px-4 py-3 flex items-center justify-between gap-3 text-sm cursor-pointer ${
                      selectedPolicyId === p.id ? "bg-teal-50/50" : "hover:bg-slate-50"
                    }`}
                    onClick={() => handleSelectVersion(p)}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-slate-900">
                          {p.version_label}
                        </span>
                        <span className="font-medium text-slate-800 truncate">{p.name}</span>
                        <DecisionBadge value={p.status} />
                      </div>
                      <div className="text-xs text-slate-500 mt-0.5 font-mono">
                        Published: {formatTimestamp(p.published_at)} &bull; By {p.created_by}
                      </div>
                    </div>
                    {p.status !== "active" && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleActivate(p);
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 shrink-0"
                      >
                        <RotateCcw className="w-3 h-3" />
                        {p.status === "archived" ? "Rollback" : "Activate"}
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900">
                Rego v1 Policy Editor (package agentshield.authz)
              </h2>
              <div className="flex flex-wrap items-center gap-2">
                {policies.length > 0 && (
                  <button
                    id="btn-toggle-policy-diff"
                    type="button"
                    onClick={() => setShowDiff((prev) => !prev)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border ${
                      showDiff
                        ? "bg-slate-900 text-white border-slate-900"
                        : "bg-white text-slate-700 border-slate-300 hover:bg-slate-50"
                    }`}
                  >
                    <GitCompareArrows className="w-3.5 h-3.5" />
                    {showDiff ? "Hide Diff" : "Compare Diff"}
                  </button>
                )}
                <button
                  id="btn-verify-guardrails-editor"
                  type="button"
                  onClick={() => void handleVerifyGuardrails("editor")}
                  disabled={verifyingGuardrails || !editorSource.trim()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white text-slate-800 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-teal-700" />
                  {verifyingGuardrails ? "Verifying..." : "Verify 8 Guardrails (Editor)"}
                </button>
                <button
                  id="btn-verify-guardrails-active"
                  type="button"
                  onClick={() => void handleVerifyGuardrails("active")}
                  disabled={verifyingGuardrails}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50"
                >
                  Verify Active
                </button>
                <button
                  id="btn-save-policy-draft"
                  type="button"
                  onClick={() => void handleSaveDraft()}
                  disabled={savingDraft}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-teal-700 text-white rounded-md hover:bg-teal-800 disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  {savingDraft ? "Compiling..." : "Compile & Save Draft"}
                </button>
              </div>
            </div>

            {showDiff && policies.length > 0 && (
              <div className="space-y-2 pt-1">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <label htmlFor="select-diff-base" className="font-medium text-slate-600">
                    Compare baseline version:
                  </label>
                  <select
                    id="select-diff-base"
                    value={diffBaseId || policies[0].id}
                    onChange={(e) => setDiffBaseId(e.target.value)}
                    className="px-2.5 py-1 text-xs font-mono border border-slate-300 rounded-md bg-white"
                  >
                    {policies.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.version_label} — {p.name} ({p.status})
                      </option>
                    ))}
                  </select>
                </div>
                {(() => {
                  const basePolicy =
                    policies.find((p) => p.id === diffBaseId) ??
                    policies.find((p) => p.status === "active") ??
                    policies[0];
                  return (
                    <PolicyDiffViewer
                      baseLabel={`${basePolicy.version_label} (${basePolicy.name})`}
                      baseSource={basePolicy.rego_source}
                      compareLabel="Current Editor Buffer"
                      compareSource={editorSource}
                    />
                  );
                })()}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <input
                id="input-draft-name"
                type="text"
                value={draftName}
                onChange={(e) => setDraftName(e.target.value)}
                placeholder="Draft version name"
                className="px-3 py-1.5 text-xs border border-slate-300 rounded-md font-mono"
              />
              <input
                id="input-draft-desc"
                type="text"
                value={draftDescription}
                onChange={(e) => setDraftDescription(e.target.value)}
                placeholder="Change justification"
                className="px-3 py-1.5 text-xs border border-slate-300 rounded-md"
              />
            </div>

            <textarea
              id="textarea-rego-editor"
              value={editorSource}
              onChange={(e) => setEditorSource(e.target.value)}
              rows={20}
              spellCheck={false}
              className="w-full bg-slate-950 text-slate-100 font-mono text-xs p-3.5 rounded-md border border-slate-800 focus:outline-none focus:ring-2 focus:ring-teal-500/40 leading-relaxed"
            />
          </div>

          {guardrailReport && (
            <div
              id="panel-guardrail-report"
              className="bg-white border border-slate-200 rounded-lg overflow-hidden"
            >
              <div
                className={`px-4 py-3 border-b flex flex-wrap items-center justify-between gap-2 ${
                  guardrailReport.all_passed
                    ? "bg-emerald-50 border-emerald-200"
                    : "bg-red-50 border-red-200"
                }`}
              >
                <div className="flex items-center gap-2">
                  {guardrailReport.all_passed ? (
                    <ShieldCheck className="w-4 h-4 text-emerald-700" />
                  ) : (
                    <ShieldAlert className="w-4 h-4 text-red-700" />
                  )}
                  <span
                    className={`text-sm font-semibold ${
                      guardrailReport.all_passed ? "text-emerald-900" : "text-red-900"
                    }`}
                  >
                    Pre-Activation Security Guardrails:{" "}
                    {guardrailReport.passed_count}/{guardrailReport.total_count} Passed
                  </span>
                </div>
                <span className="text-xs font-mono text-slate-600 tabular-nums">
                  {guardrailReport.evaluated_source} &bull; {guardrailReport.total_latency_ms} ms
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase tracking-wider text-[11px]">
                    <tr>
                      <th className="px-3 py-2 font-medium">Guardrail</th>
                      <th className="px-3 py-2 font-medium">Threat</th>
                      <th className="px-3 py-2 font-medium">Expected</th>
                      <th className="px-3 py-2 font-medium">Actual</th>
                      <th className="px-3 py-2 font-medium">Status</th>
                      <th className="px-3 py-2 font-medium text-right">Latency</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {guardrailReport.results.map((item) => (
                      <tr key={item.id} className={item.passed ? "" : "bg-red-50/50"}>
                        <td className="px-3 py-2">
                          <div className="font-mono font-semibold text-slate-900">{item.id}</div>
                          <div className="text-slate-600">{item.name}</div>
                        </td>
                        <td className="px-3 py-2 font-mono text-slate-700">{item.threat_ref}</td>
                        <td className="px-3 py-2">
                          <DecisionBadge value={item.expected_effect} />
                        </td>
                        <td className="px-3 py-2">
                          <DecisionBadge value={item.actual_effect} />
                        </td>
                        <td className="px-3 py-2">
                          <DecisionBadge value={item.passed ? "OK" : "DENY"} />
                        </td>
                        <td className="px-3 py-2 font-mono text-right text-slate-600 tabular-nums">
                          {item.latency_ms}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>

        <section className="xl:col-span-5">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Dry-Run Policy Simulator
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Evaluates deterministically inside OPA without executing any tool or mutating live
                enforcement.
              </p>
            </div>

            <form onSubmit={(e) => void handleSimulate(e)} className="space-y-3">
              <div>
                <label htmlFor="sim-agent" className="block text-xs font-medium text-slate-700 mb-1">
                  Verified Agent Subject
                </label>
                <select
                  id="sim-agent"
                  value={simAgentId}
                  onChange={(e) => setSimAgentId(e.target.value)}
                  className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md bg-white"
                >
                  {agents.length === 0 ? (
                    <option value="">No agents provisioned — create one first</option>
                  ) : (
                    agents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.roles.join(", ") || "no roles"})
                      </option>
                    ))
                  )}
                </select>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2">
                  <label
                    htmlFor="sim-parent-agent"
                    className="block text-xs font-medium text-slate-700 mb-1"
                  >
                    Delegated By Parent (Optional Attenuation)
                  </label>
                  <select
                    id="sim-parent-agent"
                    value={simParentAgentId}
                    onChange={(e) => setSimParentAgentId(e.target.value)}
                    className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md bg-white"
                  >
                    <option value="">None (Direct Invocation)</option>
                    {agents
                      .filter((a) => a.id !== simAgentId)
                      .map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} ({a.allowed_tools.length} tools)
                        </option>
                      ))}
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="sim-delegation-depth"
                    className="block text-xs font-medium text-slate-700 mb-1"
                  >
                    Hop Depth
                  </label>
                  <input
                    id="sim-delegation-depth"
                    type="number"
                    min={1}
                    max={10}
                    disabled={!simParentAgentId}
                    value={simDelegationDepth}
                    onChange={(e) => setSimDelegationDepth(Number(e.target.value) || 1)}
                    className="w-full px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-md bg-white disabled:bg-slate-100 disabled:text-slate-400"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="sim-tool" className="block text-xs font-medium text-slate-700 mb-1">
                  Target Tool Resource
                </label>
                <select
                  id="sim-tool"
                  value={simToolName}
                  onChange={(e) => handleToolChange(e.target.value)}
                  className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md bg-white font-mono"
                >
                  {tools.map((t) => (
                    <option key={t.id} value={t.name}>
                      {t.name} ({t.risk_tier} / {t.side_effect_type})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="sim-args" className="block text-xs font-medium text-slate-700 mb-1">
                  Canonical Tool Arguments (JSON)
                </label>
                <textarea
                  id="sim-args"
                  rows={5}
                  value={simArgsJson}
                  onChange={(e) => setSimArgsJson(e.target.value)}
                  spellCheck={false}
                  className="w-full bg-slate-950 text-slate-100 font-mono text-xs p-3 rounded-md border border-slate-800"
                />
              </div>

              <div>
                <div className="text-xs font-medium text-slate-700 mb-1.5">
                  Session Taint Labels (Simulated Context)
                </div>
                <div className="flex gap-2">
                  {["internal", "confidential", "restricted"].map((label) => (
                    <label
                      key={label}
                      className="inline-flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded border border-slate-200 bg-slate-50 cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={simTaints.includes(label)}
                        onChange={() => toggleTaint(label)}
                        className="accent-teal-700"
                      />
                      {label}
                    </label>
                  ))}
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-700 mb-1.5">Evaluate Against</div>
                <div className="flex gap-3 text-xs">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="radio"
                      name="simTarget"
                      checked={simTarget === "active"}
                      onChange={() => setSimTarget("active")}
                      className="accent-teal-700"
                    />
                    Live Active Policy
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="radio"
                      name="simTarget"
                      checked={simTarget === "editor"}
                      onChange={() => setSimTarget("editor")}
                      className="accent-teal-700"
                    />
                    Unsaved Editor Rego (Isolated)
                  </label>
                </div>
              </div>

              <button
                id="btn-run-simulation"
                type="submit"
                disabled={simulating || agents.length === 0}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                {simulating ? "Evaluating in OPA..." : "Run Dry-Run Simulation"}
              </button>
            </form>

            {simResult && (
              <div className="border-t border-slate-200 pt-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-medium text-slate-500">VERDICT</span>
                    <DecisionBadge value={simResult.decision.effect} />
                  </div>
                  <span className="text-xs font-mono text-slate-500 tabular-nums">
                    {simResult.latency_ms} ms
                  </span>
                </div>
                <div className="text-xs text-slate-700">{simResult.decision.rationale}</div>
                <div className="bg-slate-50 border border-slate-200 rounded p-3 text-xs font-mono space-y-1">
                  <div>
                    <span className="text-slate-500">source: </span>
                    <span className="text-slate-900">{simResult.evaluated_source}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">rules: </span>
                    <span className="text-slate-900">
                      {simResult.decision.matched_rule_ids.join(", ")}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">obligations: </span>
                    <span className="text-slate-900">
                      timeout={simResult.decision.obligations.timeout_ms}ms, redact=
                      {String(simResult.decision.obligations.redact_output)}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
