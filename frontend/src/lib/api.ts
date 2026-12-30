import type {
  AgentKeySummary,
  AgentRecord,
  AuditLogRecord,
  AuditVerifyResponse,
  CreateAgentPayload,
  CreateAgentResponse,
  DashboardSummary,
  HealthResponse,
  PolicySimulatePayload,
  PolicySimulateResponse,
  PolicyVersionRecord,
  ToolRecord,
} from "@/lib/types";

const BASE = "/api/control-plane";

export class ControlPlaneApiError extends Error {
  status: number;
  errorCode: string;

  constructor(status: number, errorCode: string, message: string) {
    super(message);
    this.status = status;
    this.errorCode = errorCode;
  }
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    cache: "no-store",
  });

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { message: text };
    }
  }

  if (!res.ok) {
    const errObj = (parsed && typeof parsed === "object" ? parsed : {}) as Record<string, unknown>;
    const message =
      typeof errObj.message === "string"
        ? errObj.message
        : typeof errObj.detail === "string"
          ? errObj.detail
          : `Request failed with status ${res.status}`;
    const errorCode =
      typeof errObj.error_code === "string" ? errObj.error_code : `HTTP_${res.status}`;
    throw new ControlPlaneApiError(res.status, errorCode, message);
  }

  return parsed as T;
}

export const controlPlaneApi = {
  getHealth: () => apiFetch<HealthResponse>("/health"),
  getDashboardSummary: () => apiFetch<DashboardSummary>("/dashboard/summary"),
  listAgents: () => apiFetch<AgentRecord[]>("/agents"),
  createAgent: (payload: CreateAgentPayload) =>
    apiFetch<CreateAgentResponse>("/agents", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  revokeAgentKey: (agentId: string, keyId: string) =>
    apiFetch<AgentKeySummary>(`/agents/${agentId}/keys/${keyId}/revoke`, {
      method: "POST",
    }),
  rotateAgentKey: (
    agentId: string,
    payload: { label: string; expires_in_hours?: number | null; revoke_existing?: boolean },
  ) =>
    apiFetch<import("@/lib/types").RotateAgentKeyResponse>(`/agents/${agentId}/keys/rotate`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listTools: () => apiFetch<ToolRecord[]>("/tools"),
  listPolicies: () => apiFetch<PolicyVersionRecord[]>("/policies"),
  createPolicyDraft: (payload: { name: string; description: string; rego_source: string }) =>
    apiFetch<PolicyVersionRecord>("/policies", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  activatePolicy: (policyId: string) =>
    apiFetch<PolicyVersionRecord>(`/policies/${policyId}/activate`, {
      method: "POST",
    }),
  simulatePolicy: (payload: PolicySimulatePayload) =>
    apiFetch<PolicySimulateResponse>("/policies/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listAuditLogs: (params?: { event_type?: string; tool_name?: string; limit?: number }) => {
    const search = new URLSearchParams();
    if (params?.event_type) search.set("event_type", params.event_type);
    if (params?.tool_name) search.set("tool_name", params.tool_name);
    if (params?.limit) search.set("limit", String(params.limit));
    const qs = search.toString();
    return apiFetch<AuditLogRecord[]>(`/audit/logs${qs ? `?${qs}` : ""}`);
  },
  verifyAuditChain: () => apiFetch<AuditVerifyResponse>("/audit/verify"),
  createAuditCheckpoint: () =>
    apiFetch<import("@/lib/types").AuditCheckpointRecord>("/audit/checkpoints", {
      method: "POST",
    }),
  listApprovals: (params?: { status?: string; limit?: number }) => {
    const search = new URLSearchParams();
    if (params?.status) search.set("status", params.status);
    if (params?.limit) search.set("limit", String(params.limit));
    const qs = search.toString();
    return apiFetch<import("@/lib/types").ApprovalRecord[]>(
      `/approvals${qs ? `?${qs}` : ""}`,
    );
  },
  decideApproval: (
    approvalId: string,
    payload: import("@/lib/types").DecideApprovalPayload,
  ) =>
    apiFetch<import("@/lib/types").ApprovalRecord>(`/approvals/${approvalId}/decide`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateAgentStatus: (agentId: string, status: "active" | "suspended" | "revoked") =>
    apiFetch<AgentRecord>(`/agents/${agentId}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  releaseAgentQuarantine: (agentId: string, reason: string) =>
    apiFetch<AgentRecord>(`/agents/${agentId}/quarantine/release`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  containAgent: (agentId: string, reason: string) =>
    apiFetch<import("@/lib/types").AgentContainResponse>(`/agents/${agentId}/contain`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  updateAgentPermissions: (
    agentId: string,
    payload: import("@/lib/types").UpdateAgentPermissionsPayload,
  ) =>
    apiFetch<AgentRecord>(`/agents/${agentId}/permissions`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  updateToolEnabled: (toolId: string, enabled: boolean) =>
    apiFetch<ToolRecord>(`/tools/${toolId}/enabled`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  repinToolManifest: (
    toolId: string,
    payload: import("@/lib/types").RepinToolManifestPayload,
  ) =>
    apiFetch<ToolRecord>(`/tools/${toolId}/repin`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listIncidents: (params?: { severity?: string; event_type?: string; limit?: number }) => {
    const search = new URLSearchParams();
    if (params?.severity) search.set("severity", params.severity);
    if (params?.event_type) search.set("event_type", params.event_type);
    if (params?.limit) search.set("limit", String(params.limit));
    const qs = search.toString();
    return apiFetch<import("@/lib/types").IncidentsSummaryResponse>(
      `/incidents${qs ? `?${qs}` : ""}`,
    );
  },
  listTraces: (limit = 40) =>
    apiFetch<import("@/lib/types").TraceSummaryRecord[]>(`/traces?limit=${limit}`),
  listBenchmarks: (params?: { split?: string; defense_mode?: string }) => {
    const search = new URLSearchParams();
    if (params?.split) search.set("split", params.split);
    if (params?.defense_mode) search.set("defense_mode", params.defense_mode);
    const qs = search.toString();
    return apiFetch<import("@/lib/types").BenchmarkRunRecord[]>(
      `/benchmarks${qs ? `?${qs}` : ""}`,
    );
  },
  getSystemConfig: () => apiFetch<import("@/lib/types").SystemConfigRecord>("/system/config"),
  getSystemSlo: () => apiFetch<import("@/lib/types").SLOSnapshotRecord>("/system/slo"),
  prometheusMetricsUrl: () => `${BASE}/metrics`,
  verifyPolicyGuardrails: (payload: import("@/lib/types").PolicyGuardrailsPayload = {}) =>
    apiFetch<import("@/lib/types").PolicyGuardrailsReport>("/policies/verify-guardrails", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  auditExportUrl: (params: { format: "json" | "csv"; event_type?: string; tool_name?: string }) => {
    const search = new URLSearchParams({ format: params.format });
    if (params.event_type) search.set("event_type", params.event_type);
    if (params.tool_name) search.set("tool_name", params.tool_name);
    return `${BASE}/audit/export?${search.toString()}`;
  },
  auditProofBundleUrl: () => `${BASE}/audit/proof-bundle`,
  getSession: async (): Promise<import("@/lib/types").AdminSessionResponse> => {
    const res = await fetch("/api/auth/session", { cache: "no-store" });
    if (!res.ok) return { authenticated: false, principal: null };
    return (await res.json()) as import("@/lib/types").AdminSessionResponse;
  },
  login: async (email: string, password: string) => {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
      cache: "no-store",
    });
    const text = await res.text();
    const parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    if (!res.ok) {
      const msg =
        typeof parsed.message === "string"
          ? parsed.message
          : typeof parsed.detail === "string"
            ? parsed.detail
            : `Login failed (${res.status})`;
      const code = typeof parsed.error_code === "string" ? parsed.error_code : `HTTP_${res.status}`;
      throw new ControlPlaneApiError(res.status, code, msg);
    }
    return parsed as { authenticated: boolean; email: string; role: string; expires_in: number };
  },
  logout: async () => {
    await fetch("/api/auth/logout", { method: "POST", cache: "no-store" });
  },
};
