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
};
