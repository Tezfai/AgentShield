/**
 * Strict TypeScript API contracts synchronized with FastAPI Control Plane schemas.
 */

export interface HealthResponse {
  status: string;
  database: string;
  opa: string;
  policy_engine: string;
  version: string;
}

export interface DashboardSummary {
  agents_total: number;
  agents_active: number;
  tools_total: number;
  tools_enabled: number;
  active_policy_version: string | null;
  active_policy_name: string | null;
  opa_status: string;
  audit_events_total: number;
  audit_allowed_count: number;
  audit_denied_count: number;
  audit_auth_denied_count: number;
  audit_chain_valid: boolean;
  pending_approvals_count: number;
}

export interface AgentKeySummary {
  id: string;
  key_prefix: string;
  label: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface AgentRecord {
  id: string;
  name: string;
  description: string;
  roles: string[];
  allowed_tools: string[];
  status: string;
  created_at: string;
  updated_at: string;
  keys: AgentKeySummary[];
}

export interface CreateAgentPayload {
  name: string;
  description: string;
  roles: string[];
  allowed_tools: string[];
  key_label: string;
}

export interface CreateAgentResponse {
  agent: AgentRecord;
  key_id: string;
  key_prefix: string;
  initial_api_key: string;
}

export interface ToolRecord {
  id: string;
  name: string;
  version: string;
  description: string;
  transport: string;
  risk_tier: "low" | "medium" | "high" | "critical";
  side_effect_type: "read_only" | "write" | "destructive" | "external_egress";
  sandbox_profile: string;
  manifest_sha256: string;
  enabled: boolean;
  input_schema: Record<string, unknown>;
  output_schema: Record<string, unknown>;
}

export interface PolicyVersionRecord {
  id: string;
  version_number: number;
  version_label: string;
  name: string;
  description: string;
  engine: string;
  rego_source: string;
  bundle_sha256: string;
  status: "draft" | "active" | "archived";
  created_by: string;
  created_at: string;
  published_at: string | null;
}

export interface PolicyObligations {
  timeout_ms: number;
  sandbox_profile: string;
  redact_output: boolean;
}

export interface PolicyDecision {
  effect: "ALLOW" | "DENY" | "REQUIRE_APPROVAL";
  policy_version: string;
  matched_rule_ids: string[];
  rationale: string;
  obligations: PolicyObligations;
}

export interface PolicySimulatePayload {
  agent_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  session_taint_labels: string[];
  acting_user_id?: string | null;
  policy_version_id?: string | null;
  rego_source?: string | null;
}

export interface PolicySimulateResponse {
  decision: PolicyDecision;
  evaluated_source: string;
  latency_ms: number;
}

export interface AuditLogRecord {
  seq_id: number;
  id: string;
  timestamp: string;
  trace_id: string;
  event_type: string;
  agent_id: string | null;
  actor_id: string | null;
  tool_name: string | null;
  decision: string;
  policy_version_id: string | null;
  matched_rule_ids: string[];
  redacted_payload: Record<string, unknown>;
  outcome: string;
  prev_hash: string;
  entry_hash: string;
}

export interface RotateAgentKeyResponse {
  agent_id: string;
  key_id: string;
  key_prefix: string;
  label: string;
  expires_at: string | null;
  revoked_previous_count: number;
  api_key: string;
}

export interface AuditCheckpointRecord {
  id: string;
  through_seq_id: number;
  chain_head_hash: string;
  key_id: string;
  signature_hmac: string;
  created_by: string;
  created_at: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  checked_count: number;
  last_seq_id: number | null;
  head_hash: string;
  first_broken_seq_id: number | null;
  reason: string | null;
  checkpoints_checked?: number;
  checkpoints_valid?: boolean;
}

export interface ApprovalRecord {
  id: string;
  trace_id: string;
  request_id: string;
  run_id: string;
  agent_id: string;
  agent_name: string;
  tool_id: string;
  tool_name: string;
  tool_version: string;
  tool_manifest_sha256: string;
  acting_user_id: string | null;
  canonical_args_redacted: Record<string, unknown>;
  canonical_args_sha256: string;
  policy_version_id: string;
  matched_rule_ids: string[];
  rationale: string;
  binding_sha256: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED" | "EXECUTING" | "EXECUTED" | "FAILED";
  expires_at: string;
  decided_by: string | null;
  decided_by_email: string | null;
  decision_note: string | null;
  decided_at: string | null;
  consumed_at: string | null;
  execution_result_redacted: Record<string, unknown> | null;
  execution_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface DecideApprovalPayload {
  decision: "APPROVED" | "REJECTED";
  note: string;
}
