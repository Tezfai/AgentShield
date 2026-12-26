"use client";

import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Play, RotateCcw, Save } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type {
  AgentRecord,
  PolicySimulateResponse,
  PolicyVersionRecord,
  ToolRecord,
} from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

const DEFAULT_ARGS_BY_TOOL: Record<string, string> = {
  AddNumbers: JSON.stringify({ a: 100, b: 25 }, null, 2),
  LookupCatalog: JSON.stringify({ category: "security", limit: 5 }, null, 2),
  DeleteSyntheticRecord: JSON.stringify(
    { record_id: "REC-001", reason: "Policy simulation check" },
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

  // Draft Editor State
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>("");
  const [draftName, setDraftName] = useState("custom-policy-draft");
  const [draftDescription, setDraftDescription] = useState("Updated Rego v1 policy draft");
  const [editorSource, setEditorSource] = useState("");
  const [savingDraft, setSavingDraft] = useState(false);

  // Policy Simulator State
  const [simAgentId, setSimAgentId] = useState("");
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
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">
                Rego v1 Policy Editor (package agentshield.authz)
              </h2>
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
