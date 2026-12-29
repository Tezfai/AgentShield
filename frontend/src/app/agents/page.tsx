"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Check,
  Copy,
  KeyRound,
  PauseCircle,
  PlayCircle,
  Plus,
  RefreshCw,
  ShieldOff,
} from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";
import type {
  AgentRecord,
  CreateAgentResponse,
  RotateAgentKeyResponse,
  ToolRecord,
} from "@/lib/types";
import { DecisionBadge, formatTimestamp } from "@/components/Badges";

export default function AgentsPage() {
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [tools, setTools] = useState<ToolRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [rolesInput, setRolesInput] = useState("analyst");
  const [selectedTools, setSelectedTools] = useState<string[]>(["AddNumbers"]);
  const [submitting, setSubmitting] = useState(false);
  const [createdKey, setCreatedKey] = useState<CreateAgentResponse | null>(null);
  const [rotatedKey, setRotatedKey] = useState<{
    agentName: string;
    response: RotateAgentKeyResponse;
  } | null>(null);
  const [busyAgentId, setBusyAgentId] = useState<string | null>(null);
  const [releaseTargetId, setReleaseTargetId] = useState<string | null>(null);
  const [releaseReason, setReleaseReason] = useState("");
  const [copied, setCopied] = useState(false);

  const fetchAgentsAndTools = useCallback(async () => {
    const [agentList, toolList] = await Promise.all([
      controlPlaneApi.listAgents(),
      controlPlaneApi.listTools(),
    ]);
    return { agentList, toolList };
  }, []);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { agentList, toolList } = await fetchAgentsAndTools();
      setAgents(agentList);
      setTools(toolList);
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to load agents and tools.",
      );
    } finally {
      setLoading(false);
    }
  }, [fetchAgentsAndTools]);

  useEffect(() => {
    let cancelled = false;
    void fetchAgentsAndTools()
      .then(({ agentList, toolList }) => {
        if (!cancelled) {
          setAgents(agentList);
          setTools(toolList);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(
            err instanceof ControlPlaneApiError
              ? `${err.errorCode}: ${err.message}`
              : "Failed to load agents and tools.",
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
  }, [fetchAgentsAndTools]);

  const toggleTool = (toolName: string) => {
    setSelectedTools((prev) =>
      prev.includes(toolName) ? prev.filter((t) => t !== toolName) : [...prev, toolName],
    );
  };

  const handleCreateAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setCreatedKey(null);
    try {
      const roles = rolesInput
        .split(",")
        .map((r) => r.trim())
        .filter(Boolean);
      const created = await controlPlaneApi.createAgent({
        name: name.trim(),
        description: description.trim(),
        roles,
        allowed_tools: selectedTools,
        key_label: "initial",
      });
      setCreatedKey(created);
      setName("");
      setDescription("");
      await loadData();
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to provision agent.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevokeKey = async (agentId: string, keyId: string) => {
    setError(null);
    try {
      await controlPlaneApi.revokeAgentKey(agentId, keyId);
      await loadData();
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to revoke agent key.",
      );
    }
  };

  const handleRotateKey = async (agent: AgentRecord) => {
    setBusyAgentId(agent.id);
    setError(null);
    setRotatedKey(null);
    try {
      const response = await controlPlaneApi.rotateAgentKey(agent.id, {
        label: `rotated-${new Date().toISOString().slice(0, 10)}`,
        revoke_existing: false,
      });
      setRotatedKey({ agentName: agent.name, response });
      await loadData();
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to rotate agent key.",
      );
    } finally {
      setBusyAgentId(null);
    }
  };

  const handleToggleStatus = async (agent: AgentRecord) => {
    if (agent.status === "suspended") {
      setReleaseTargetId(releaseTargetId === agent.id ? null : agent.id);
      setReleaseReason("");
      return;
    }
    setBusyAgentId(agent.id);
    setError(null);
    try {
      await controlPlaneApi.updateAgentStatus(agent.id, "suspended");
      await loadData();
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to suspend agent.",
      );
    } finally {
      setBusyAgentId(null);
    }
  };

  const handleReleaseQuarantine = async (agent: AgentRecord) => {
    const trimmed = releaseReason.trim();
    if (trimmed.length < 5) {
      setError("Enter an investigation note (at least 5 characters) before releasing quarantine.");
      return;
    }
    setBusyAgentId(agent.id);
    setError(null);
    try {
      await controlPlaneApi.releaseAgentQuarantine(agent.id, trimmed);
      setReleaseTargetId(null);
      setReleaseReason("");
      await loadData();
    } catch (err) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Failed to release agent from quarantine.",
      );
    } finally {
      setBusyAgentId(null);
    }
  };

  const handleCopyKey = async (key: string) => {
    try {
      await navigator.clipboard.writeText(key);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900">
          Agents &amp; Cryptographic Identities
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Provision agent identities with least-privilege tool allowlists and manage peppered
          HMAC-SHA256 API keys.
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

      {createdKey && (
        <section className="bg-amber-50 border border-amber-300 rounded-lg p-4 space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-amber-950">
              <KeyRound className="w-4 h-4 text-amber-700" />
              One-Time Agent API Key Issued for {createdKey.agent.name}
            </div>
            <button
              type="button"
              onClick={() => setCreatedKey(null)}
              className="text-xs text-amber-800 hover:underline"
            >
              Dismiss
            </button>
          </div>
          <p className="text-xs text-amber-900">
            Copy this key now. AgentShield stores only its server-peppered HMAC-SHA256 digest and
            cannot display the plaintext key again.
          </p>
          <div className="flex items-center gap-2">
            <code className="flex-1 bg-white border border-amber-200 rounded px-3 py-2 font-mono text-xs text-slate-900 break-all">
              {createdKey.initial_api_key}
            </code>
            <button
              id="btn-copy-api-key"
              type="button"
              onClick={() => void handleCopyKey(createdKey.initial_api_key)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
        </section>
      )}

      {rotatedKey && (
        <section className="bg-amber-50 border border-amber-300 rounded-lg p-4 space-y-2">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-amber-950">
              <KeyRound className="w-4 h-4 text-amber-700" />
              Rotated Agent API Key Issued for {rotatedKey.agentName} (
              {rotatedKey.response.key_prefix}…)
            </div>
            <button
              type="button"
              onClick={() => setRotatedKey(null)}
              className="text-xs text-amber-800 hover:underline"
            >
              Dismiss
            </button>
          </div>
          <p className="text-xs text-amber-900">
            Copy this replacement key now. Prior keys remain active until explicitly revoked so you
            can cut over zero-downtime.
          </p>
          <div className="flex items-center gap-2">
            <code className="flex-1 bg-white border border-amber-200 rounded px-3 py-2 font-mono text-xs text-slate-900 break-all">
              {rotatedKey.response.api_key}
            </code>
            <button
              id="btn-copy-rotated-api-key"
              type="button"
              onClick={() => void handleCopyKey(rotatedKey.response.api_key)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
        </section>
      )}

      <section className="bg-white border border-slate-200 rounded-lg p-5">
        <h2 className="text-sm font-semibold text-slate-900 mb-4 flex items-center gap-2">
          <Plus className="w-4 h-4 text-teal-700" />
          Provision New Agent Identity
        </h2>
        <form onSubmit={(e) => void handleCreateAgent(e)} className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="agent-name" className="block text-xs font-medium text-slate-700 mb-1">
              Agent Name (alphanumeric, `_`, `-`, `.`)
            </label>
            <input
              id="agent-name"
              type="text"
              required
              pattern="^[A-Za-z0-9_.-]+$"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. FinanceMathBot"
              className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-teal-600/30 focus:border-teal-700"
            />
          </div>

          <div>
            <label htmlFor="agent-roles" className="block text-xs font-medium text-slate-700 mb-1">
              Roles (comma-separated, e.g. `analyst, high_limit_math`)
            </label>
            <input
              id="agent-roles"
              type="text"
              value={rolesInput}
              onChange={(e) => setRolesInput(e.target.value)}
              className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md font-mono focus:outline-none focus:ring-2 focus:ring-teal-600/30 focus:border-teal-700"
            />
          </div>

          <div className="md:col-span-2">
            <label htmlFor="agent-desc" className="block text-xs font-medium text-slate-700 mb-1">
              Description
            </label>
            <input
              id="agent-desc"
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Purpose and trust scope of this agent"
              className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-teal-600/30 focus:border-teal-700"
            />
          </div>

          <div className="md:col-span-2">
            <div className="text-xs font-medium text-slate-700 mb-2">
              Explicitly Allowlisted Tools (Default-Deny Policy Data)
            </div>
            <div className="flex flex-wrap gap-2">
              {tools.map((tool) => {
                const checked = selectedTools.includes(tool.name);
                return (
                  <label
                    key={tool.id}
                    className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-md border text-xs cursor-pointer transition-colors ${
                      checked
                        ? "bg-teal-50 border-teal-300 text-teal-900"
                        : "bg-slate-50 border-slate-200 text-slate-700 hover:bg-slate-100"
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleTool(tool.name)}
                      className="accent-teal-700"
                    />
                    <span className="font-mono font-medium">{tool.name}</span>
                    <DecisionBadge value={tool.risk_tier} />
                  </label>
                );
              })}
            </div>
          </div>

          <div className="md:col-span-2 flex justify-end">
            <button
              id="btn-provision-agent"
              type="submit"
              disabled={submitting}
              className="px-4 py-2 text-sm font-medium bg-teal-700 text-white rounded-md hover:bg-teal-800 disabled:opacity-50"
            >
              {submitting ? "Provisioning..." : "Provision Agent & Issue Key"}
            </button>
          </div>
        </form>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            Registered Agents ({agents.length})
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-xs font-mono text-slate-500 uppercase">
                <th className="px-4 py-2.5">Agent</th>
                <th className="px-4 py-2.5">Status &amp; Lifecycle</th>
                <th className="px-4 py-2.5">Roles</th>
                <th className="px-4 py-2.5">Allowed Tools</th>
                <th className="px-4 py-2.5">Issued Keys</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {agents.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    {loading ? "Loading agents..." : "No agents provisioned yet."}
                  </td>
                </tr>
              ) : (
                agents.map((agent) => {
                  const isBusy = busyAgentId === agent.id;
                  return (
                    <tr key={agent.id} className="align-top hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <div className="font-medium text-slate-900">{agent.name}</div>
                        <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                          {agent.id}
                        </div>
                        {agent.description && (
                          <div className="text-xs text-slate-600 mt-1">{agent.description}</div>
                        )}
                      </td>
                      <td className="px-4 py-3 space-y-2">
                        <div>
                          <DecisionBadge value={agent.status} />
                        </div>
                        {agent.status !== "revoked" && (
                          <div className="flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleToggleStatus(agent)}
                              className={`inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium rounded border disabled:opacity-50 ${
                                agent.status === "active"
                                  ? "bg-amber-50 text-amber-800 border-amber-200 hover:bg-amber-100"
                                  : "bg-emerald-50 text-emerald-800 border-emerald-200 hover:bg-emerald-100"
                              }`}
                            >
                              {agent.status === "active" ? (
                                <>
                                  <PauseCircle className="w-3 h-3" />
                                  Suspend
                                </>
                              ) : (
                                <>
                                  <PlayCircle className="w-3 h-3" />
                                  Release Quarantine
                                </>
                              )}
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleRotateKey(agent)}
                              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 bg-white border border-slate-300 rounded hover:bg-slate-50 disabled:opacity-50"
                            >
                              <RefreshCw className="w-3 h-3" />
                              Rotate Key
                            </button>
                          </div>
                        )}
                        {agent.status === "suspended" && releaseTargetId === agent.id && (
                          <div className="bg-emerald-50 border border-emerald-200 rounded p-2 space-y-1.5 max-w-xs">
                            <input
                              type="text"
                              value={releaseReason}
                              onChange={(e) => setReleaseReason(e.target.value)}
                              placeholder="Incident review note (required)..."
                              className="w-full px-2 py-1 text-xs bg-white border border-emerald-300 rounded"
                            />
                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleReleaseQuarantine(agent)}
                                className="px-2 py-1 text-[11px] font-medium bg-emerald-700 text-white rounded hover:bg-emerald-800 disabled:opacity-50"
                              >
                                Confirm Audited Release
                              </button>
                              <button
                                type="button"
                                onClick={() => setReleaseTargetId(null)}
                                className="px-2 py-1 text-[11px] text-slate-600 hover:underline"
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-700">
                        {agent.roles.length > 0 ? agent.roles.join(", ") : "—"}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-700">
                        {agent.allowed_tools.length > 0
                          ? agent.allowed_tools.join(", ")
                          : "None (deny all)"}
                      </td>
                      <td className="px-4 py-3 space-y-1.5">
                        {agent.keys.map((key) => (
                          <div
                            key={key.id}
                            className="flex items-center justify-between gap-2 bg-slate-50 border border-slate-200 rounded px-2.5 py-1.5 text-xs"
                          >
                            <div>
                              <div className="font-mono font-medium text-slate-800">
                                {key.key_prefix}…
                                <span className="ml-1.5 text-[10px] font-normal text-slate-500">
                                  ({key.label})
                                </span>
                              </div>
                              <div className="text-[11px] text-slate-500">
                                Last used: {formatTimestamp(key.last_used_at)}
                              </div>
                            </div>
                            {key.revoked_at ? (
                              <DecisionBadge value="REVOKED" />
                            ) : (
                              <button
                                type="button"
                                onClick={() => void handleRevokeKey(agent.id, key.id)}
                                className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-red-700 bg-red-50 border border-red-200 rounded hover:bg-red-100"
                              >
                                <ShieldOff className="w-3 h-3" />
                                Revoke
                              </button>
                            )}
                          </div>
                        ))}
                      </td>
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
