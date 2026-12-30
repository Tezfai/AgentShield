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
  delegation_parent_agent_id?: string | null;
  delegation_depth?: number;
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

export interface AdminPrincipalRecord {
  actor_id: string;
  email: string;
  role: "viewer" | "operator" | "approver" | "security_admin";
  auth_method: string;
}

export interface AdminSessionResponse {
  authenticated: boolean;
  principal: AdminPrincipalRecord | null;
}

export interface SecurityIncidentItem {
  seq_id: number;
  id: string;
  timestamp: string;
  trace_id: string;
  severity: "critical" | "high" | "medium";
  category: string;
  event_type: string;
  actor_id: string | null;
  agent_id: string | null;
  tool_name: string | null;
  decision: string;
  outcome: string;
  matched_rule_ids: string[];
  redacted_payload: Record<string, unknown>;
}

export interface RuleHitCount {
  rule_id: string;
  count: number;
}

export interface IncidentsSummaryResponse {
  total: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  top_rules: RuleHitCount[];
  items: SecurityIncidentItem[];
}

export interface TraceEventStage {
  seq_id: number;
  timestamp: string;
  event_type: string;
  decision: string;
  outcome: string;
  tool_name: string | null;
  actor_id: string | null;
  policy_version_id: string | null;
  matched_rule_ids: string[];
  latency_ms: number | null;
  redacted_payload: Record<string, unknown>;
}

export interface TraceSummaryRecord {
  trace_id: string;
  run_id: string | null;
  agent_id: string | null;
  actor_id: string | null;
  primary_tool: string | null;
  final_decision: string;
  final_outcome: string;
  session_taint_labels: string[];
  started_at: string;
  ended_at: string;
  event_count: number;
  stages: TraceEventStage[];
}

export interface BenchmarkRunRecord {
  id: string;
  suite_name: string;
  split: "dev" | "held_out";
  defense_mode: "M1" | "M2" | "M3" | "M4";
  model_id: string;
  policy_version: string;
  config_sha256: string;
  metrics_json: Record<string, unknown>;
  artifact_path: string;
  created_at: string;
}

export interface SystemConfigRecord {
  app_env: string;
  version: string;
  policy_engine: string;
  opa_url: string;
  opa_status: string;
  policy_fail_closed: boolean;
  admin_auth_mode: string;
  allow_bootstrap_admin_token: boolean;
  auth0_configured: boolean;
  jwt_access_token_ttl_minutes: number;
  crypto_key_id: string;
  sandbox_python_image: string;
  sandbox_memory_mb: number;
  sandbox_pids_limit: number;
  sandbox_healthy: boolean;
  egress_allowed_hosts: string[];
  egress_allow_http_in_non_prod: boolean;
  egress_max_redirects: number;
  notification_mode: string;
  resend_configured: boolean;
  webhook_configured: boolean;
  webhook_allowed_hosts: string[];
  approval_default_ttl_seconds: number;
  approval_ui_base_url: string;
  default_max_calls_per_minute: number;
  default_max_tokens_per_hour: number;
  idempotency_ttl_hours: number;
  sql_max_rows: number;
  sql_statement_timeout_ms: number;
  llm_provider: string;
  openai_tracing_disabled: boolean;
  otel_exporter_mode: string;
  otel_service_name: string;
  otel_otlp_endpoint: string;
  otel_redaction_enforced: boolean;
  otel_allow_external_export: boolean;
  delegation_max_depth: number;
  delegation_max_ttl_seconds: number;
  anomaly_circuit_breaker_enabled: boolean;
  anomaly_denial_burst_threshold: number;
  anomaly_denial_window_seconds: number;
  credential_broker_scopes: string[];
  redaction_pattern_labels: string[];
}

export interface AgentContainResponse {
  agent: AgentRecord;
  previous_status: string;
  revoked_keys_count: number;
  rejected_approvals_count: number;
  reason: string;
  trace_id: string;
}

export interface UpdateAgentPermissionsPayload {
  roles?: string[];
  allowed_tools?: string[];
  rate_limits?: Record<string, number>;
  token_budget?: Record<string, number>;
  reason: string;
}

export interface RepinToolManifestPayload {
  expected_current_sha256: string;
  new_manifest_sha256: string;
  reason: string;
}

export interface SLOSnapshotRecord {
  uptime_seconds: number;
  total_gateway_requests: number;
  total_policy_evaluations: number;
  decisions: Record<string, number>;
  fail_closed_events: number;
  circuit_breaker_trips: number;
  emergency_containments: number;
  approvals_created: number;
  approvals_executed: number;
  policy_eval_p50_ms: number | null;
  policy_eval_p95_ms: number | null;
  policy_eval_p99_ms: number | null;
  gateway_p50_ms: number | null;
  gateway_p95_ms: number | null;
  gateway_p99_ms: number | null;
  sandbox_p50_ms: number | null;
  sandbox_p95_ms: number | null;
  policy_slo_target_p95_ms: number;
  policy_slo_met: boolean;
  gateway_slo_target_p95_ms: number;
  gateway_slo_met: boolean;
  fail_closed_zero_target_met: boolean;
}

export interface GuardrailCaseResult {
  id: string;
  name: string;
  threat_ref: string;
  expected_effect: "ALLOW" | "DENY" | "REQUIRE_APPROVAL";
  actual_effect: string;
  passed: boolean;
  matched_rule_ids: string[];
  rationale: string;
  latency_ms: number;
}

export interface PolicyGuardrailsReport {
  all_passed: boolean;
  passed_count: number;
  failed_count: number;
  total_count: number;
  evaluated_source: string;
  total_latency_ms: number;
  results: GuardrailCaseResult[];
}

export interface PolicyGuardrailsPayload {
  policy_version_id?: string | null;
  rego_source?: string | null;
}
