# AgentShield Architecture

> **Current Implementation Status:** **Phases 1–12 Implemented & Verified — Full Control Plane, Hardened Sandbox & MCP Adapter, Bound HITL Approvals, Multi-Agent Delegation Attenuation, Automated Denial-Burst Circuit Breaker & Alerting, Atomic SOC Emergency Containment, Least-Privilege Scope Governance, Audited MCP Manifest Re-Pinning, Offline-Verifiable Audit Proof Bundles, Multi-Provider Governed Agent Runtime (`mock`/`openai`/`anthropic`), Bounded-Cardinality Prometheus Telemetry & Live SLO Observability, Pre-Activation Rego Security Guardrail Verification, 11-View Console, OpenTelemetry/Jaeger Observability, Node 24 CI Security Gates, Disaster Recovery Runbook, and Reproducible M1–M4 Benchmarks.**
> See Section 7 for exact per-component status and [`BENCHMARK.md`](BENCHMARK.md) for measured evaluation results.

---

## 1. Architectural Principle

**AI agents reason, plan, and propose actions. Deterministic security infrastructure authorizes, restricts, validates, and enforces those actions.**

The LLM is treated as an untrusted decision proposer inside the data plane — never as a security boundary. Every protected tool invocation passes through the trusted Control Plane Gateway, which enforces default-deny authorization, strict schema validation, credential isolation, sandboxed execution, human approvals, redaction, and tamper-evident auditing.

---

## 2. Control Plane vs. Data Plane Topology

```mermaid
flowchart TD
    subgraph External["External / Untrusted Inputs"]
        UserPrompt["End-User Prompts & Untrusted Content"]
        AdminUser["Enterprise Security Admin / Approver"]
    end

    subgraph Frontend["Enterprise Web Console (Next.js + TS + Tailwind)"]
        AdminUI["Dashboard, Agents, Tools, Policies, Approvals, Traces, Benchmarks"]
    end

    subgraph ControlPlane["Trusted Control Plane (FastAPI Modular Monolith)"]
        AuthN["Identity & AuthN/AuthZ (Agent HMAC/JWT + Admin OIDC/RBAC)"]
        Gateway["Central Tool-Call Mediation Gateway"]
        Canon["Schema Validator & RFC 8785 Canonicalizer"]
        RateLimit["Rate, Concurrency & Token Quota Enforcer"]
        PDP["Deterministic Policy Engine (OPA / Rego — pluggable)"]
        ApprovalSM["HITL Approval State Machine (Bound, Expiring, Single-Use)"]
        CredBroker["Credential Broker (Control-Plane Only)"]
        Redactor["Output Sanitizer, Taint Tracker & PII/Secret Redactor"]
        Audit["Append-Only Hash-Chained Audit Writer"]
        Notify["Notification Dispatcher (Resend / Signed Webhooks)"]
    end

    subgraph Persistence["Control Plane Persistence & Telemetry"]
        PG[("PostgreSQL 16 (Restricted Runtime Role + Append-Only Audit)")]
        OTel["OpenTelemetry Collector -> Jaeger (Redacted Spans)"]
    end

    subgraph DataPlane["Untrusted Data Plane (Isolated Execution)"]
        AgentWorker["Agent Runtime (OpenAI Agents SDK / Scripted Harness)"]
        LLM["External LLM API (OpenAI / Anthropic)"]
        SandboxExec["Sandbox Executor (Hardened Docker Containers)"]
        EgressProxy["Allowlisted Egress Proxy (SSRF / DNS-Rebinding Guard)"]
        MCPServer["Governed MCP Servers (Manifest-Pinned)"]
        SynthTarget["Synthetic Enterprise Targets (Test DB, Mail, Ticketing)"]
    end

    AdminUser --> AdminUI
    AdminUI -->|"HTTPS + OIDC/JWT"| AuthN
    UserPrompt --> AgentWorker
    AgentWorker <-->|"Model Inference (No Privileged Creds)"| LLM
    AgentWorker -->|"Authenticated Tool Call + Idempotency Key"| AuthN

    AuthN --> Gateway
    Gateway --> RateLimit
    RateLimit --> Canon
    Canon --> PDP
    PDP -->|"DENY"| Audit
    PDP -->|"REQUIRE_APPROVAL"| ApprovalSM
    ApprovalSM --> Notify
    ApprovalSM -->|"Approved + Revalidated"| CredBroker
    PDP -->|"ALLOW"| CredBroker

    CredBroker -->|"Scoped Creds (Never to Agent)"| SandboxExec
    SandboxExec -->|"Default --network=none"| SynthTarget
    SandboxExec -->|"Explicit Allowlisted Tools Only"| EgressProxy
    EgressProxy --> SynthTarget
    CredBroker -->|"Pinned Schema Mediation"| MCPServer

    SandboxExec --> Redactor
    MCPServer --> Redactor
    Redactor --> Audit
    Redactor -->|"Sanitized Output"| AgentWorker

    Gateway --> PG
    ApprovalSM --> PG
    Audit --> PG
    Gateway --> OTel
```

### Trust Boundaries

1. **TB-1: External Input -> Agent Runtime** — Prompts, retrieved files, emails, web content, and tool results are all untrusted and assumed capable of carrying direct or indirect prompt injections.
2. **TB-2: Agent Runtime -> Control Plane Gateway** — Agents must present independently verified credentials. Self-asserted `agent_id` claims, unvalidated arguments, or tool calls outside the gateway are never trusted.
3. **TB-3: Admin UI -> Control Plane API** — Enterprise operators/approvers authenticate via OIDC/JWT with strict RBAC (`viewer`, `operator`, `approver`, `security_admin`), CSRF/XSS defenses, and audit logging of every administrative mutation.
4. **TB-4: Control Plane -> Data Plane Tool Sandboxes & MCP Servers** — Tool execution runs in hardened, isolated containers (`--network=none`, `--read-only`, `--cap-drop=ALL`, non-root, strict CPU/RAM/PID/timeout caps). Privileged credentials are scoped to the specific authorized action and never leak back into agent context or logs.
5. **TB-5: Control Plane -> Persistence & External Providers** — PostgreSQL uses a restricted runtime role that cannot `UPDATE`/`DELETE` `audit_logs`. All telemetry and logs undergo redaction prior to persistence or export.

---

## 3. Tool-Call Mediation & HITL Approval Sequence

```mermaid
sequenceDiagram
    participant A as Agent Runtime (Untrusted)
    participant GW as Control Plane Gateway
    participant PDP as Policy Engine (OPA/Rego)
    participant DB as PostgreSQL (State & Audit)
    participant HITL as Human Approver (UI/Notify)
    participant SB as Hardened Tool Sandbox

    A->>GW: POST /api/v1/gateway/invoke (Agent Creds, Idempotency-Key, tool, args)
    GW->>GW: 1. Verify Agent Auth & Key Status (Fail Closed)
    GW->>DB: 2. Check Idempotency Key & Rate/Token Quotas
    GW->>GW: 3. Strict Schema Validation & RFC 8785 Canonicalization (Compute args_hash)
    GW->>PDP: 4. Evaluate(agent, tool, canonical_args, session_taint, policy_version)

    alt Decision == DENY (or PDP Error / Timeout)
        PDP-->>GW: DENY (rule_ids, rationale)
        GW->>DB: Append Redacted Audit Event (DENIED)
        GW-->>A: 403 Forbidden (Deterministic Rule ID, Safe Error)
    else Decision == REQUIRE_APPROVAL
        PDP-->>GW: REQUIRE_APPROVAL (rule_ids, approval_policy)
        GW->>DB: Create Bound Approval (agent_id, tool_ver, args_hash, policy_hash, expires_at)
        GW->>HITL: Queue Approval + Notify (No State Change on GET)
        GW->>DB: Append Audit Event (APPROVAL_PENDING)
        GW-->>A: 202 Accepted (approval_request_id, status=PENDING)
        HITL->>GW: POST /api/v1/approvals/{id}/decide (APPROVED / REJECTED, Admin JWT)
        GW->>DB: Record Decision + Append Audit Event
        Note over GW,PDP: On Execution Trigger: Atomic State Transition APPROVED -> EXECUTING
        GW->>PDP: Revalidate Agent Status, Policy, Quotas & Binding Hash
        GW->>SB: Execute Tool with Scoped Credentials & Resource Caps
        SB-->>GW: Raw Tool Output
        GW->>GW: Validate Output Schema, Tag Sensitivity/Taint, Redact Secrets/PII
        GW->>DB: Mark EXECUTED + Append Audit Event
        GW-->>A: Return Sanitized Output (via poll/resume)
    else Decision == ALLOW
        PDP-->>GW: ALLOW (rule_ids, obligations: timeout, sandbox_profile, redaction)
        GW->>SB: Execute Tool in Isolated Sandbox (Scoped Creds Only)
        SB-->>GW: Raw Tool Output
        GW->>GW: Validate Output Schema, Apply Obligations, Tag Taint, Redact
        GW->>DB: Append Redacted Hash-Chained Audit Event (ALLOWED)
        GW-->>A: 200 OK (Sanitized Output + trace_id)
    end
```

---

## 4. Core Component Contracts

### 4.1 Deterministic Policy Decision Contract

Every policy evaluation uses a strict typed schema rather than an untyped boolean:

- **Input (`PolicyInput`):**
  - `request_id`, `trace_id`, `timestamp`
  - `agent`: `{id, name, roles, environment, trust_tier, status}`
  - `delegation`: `{acting_user_id, session_id, run_id, parent_agent_id}`
  - `tool`: `{id, name, version, risk_tier, side_effect_type, transport}`
  - `canonical_args`: Schema-validated, canonicalized JSON arguments
  - `session_context`: `{taint_labels, prior_sensitive_reads, recent_call_count}` (server-side deterministic state — never LLM conversational memory)
- **Output (`PolicyDecision`):**
  - `effect`: `"ALLOW"` | `"DENY"` | `"REQUIRE_APPROVAL"` (default: `"DENY"`)
  - `policy_version`: Immutable version ID + SHA-256 bundle hash
  - `matched_rule_ids`: Non-empty list of rule identifiers justifying the decision
  - `rationale`: Human-readable deterministic explanation
  - `obligations`: `{sandbox_profile, timeout_ms, redact_patterns, credential_scope, required_approver_roles}`
- **Fail-Closed Guarantee:** Any engine unreachable error, parse failure, timeout, or schema mismatch resolves to `effect = "DENY"` with `matched_rule_ids = ["SYSTEM_FAIL_CLOSED"]`.

### 4.2 Authoritative Data Model

To avoid split-brain authorization drift between disconnected permission tables and policy files, PostgreSQL stores authoritative governance entities projected cleanly into the policy engine bundle:

| Table | Purpose & Key Security Columns |
|---|---|
| `agents` | Agent identities (`id`, `name`, `description`, `roles`, `status`, `rate_limits`, `token_budget`, `created_at`, `updated_at`) |
| `agent_keys` | Rotatable agent credentials (`id`, `agent_id`, `key_prefix`, `key_hmac`, `expires_at`, `revoked_at`, `last_used_at`) — never stores plaintext keys |
| `tools` | Tool registry (`id`, `name`, `version`, `description`, `transport`, `input_schema`, `output_schema`, `risk_tier`, `side_effect_type`, `sandbox_profile`, `manifest_sha256`, `enabled`) |
| `policy_versions` | Immutable policy bundles (`id`, `version_number`, `engine`, `rego_source`, `bundle_sha256`, `status`: `draft`/`active`/`archived`, `created_by`, `published_at`) |
| `execution_runs` | Server-side deterministic run/session state (`id`, `agent_id`, `acting_user_id`, `taint_labels`, `status`, `token_usage`, `created_at`) |
| `idempotency_records` | Duplicate-execution protection (`idempotency_key`, `agent_id`, `request_hash`, `response_status`, `response_body`, `expires_at`) |
| `approvals` | HITL workflow state (`id`, `run_id`, `agent_id`, `tool_id`, `tool_version`, `canonical_args_redacted`, `binding_sha256`, `policy_version_id`, `matched_rule_ids`, `status`: `PENDING`/`APPROVED`/`REJECTED`/`EXPIRED`/`EXECUTING`/`EXECUTED`/`FAILED`, `expires_at`, `decided_by`, `decision_note`, `decided_at`, `consumed_at`) |
| `audit_logs` | **Append-only** tamper-evident event log (`seq_id`, `id`, `timestamp`, `trace_id`, `event_type`, `agent_id`, `actor_id`, `tool_name`, `decision`, `policy_version_id`, `matched_rule_ids`, `redacted_payload`, `outcome`, `prev_hash`, `entry_hash`) |
| `audit_checkpoints` | Signed periodic Merkle/chain anchors (`id`, `through_seq_id`, `chain_head_hash`, `signature`, `created_at`) enabling chain verification across archival/retention purges |
| `admin_users` | Local admin accounts when OIDC/Auth0 is not active (`id`, `email`, `password_hash`, `role`, `status`, `created_at`) |
| `benchmark_runs` | Reproducible evaluation run metadata and summary metrics (`id`, `suite_name`, `split`: `dev`/`held_out`, `defense_mode`, `config_hash`, `metrics_json`, `artifact_path`, `created_at`) |

### 4.3 Control Plane API Surface

All Admin endpoints require valid Admin OIDC/JWT + RBAC role verification. Agent Gateway endpoints require verified Agent Identity credentials.

- **Agent Gateway (Data-to-Control Boundary):**
  - `POST /api/v1/gateway/invoke` — Mediate a tool call (supports `Idempotency-Key` and signed `X-Delegation-Token` headers).
  - `POST /api/v1/gateway/delegations` — Issue a short-lived HS256-signed, privilege-attenuated multi-agent delegation token bound to a shared `ExecutionRun`.
  - `GET /api/v1/gateway/approvals/{approval_id}` — Poll approval status / retrieve sanitized execution result (scoped strictly to the owning `agent_id`).
- **Admin Control Plane API:**
  - `GET /api/v1/health` — Liveness & dependency readiness (DB, Policy Engine).
  - `GET / POST / PATCH / DELETE /api/v1/agents`, `PATCH /api/v1/agents/{id}/permissions` (audited least-privilege role/tool/quota updates), `POST /api/v1/agents/{id}/keys/rotate`, `POST /api/v1/agents/{id}/keys/{key_id}/revoke`, `POST /api/v1/agents/{id}/contain` (atomic SOC emergency containment), and `POST /api/v1/agents/{id}/quarantine/release` (`security_admin`-only audited release with mandatory review reason).
  - `GET / POST / PATCH /api/v1/tools` & `POST /api/v1/tools/{id}/repin` — Tool registry, schemas, risk tiers, MCP manifest pinning, kill-switch, and optimistic-concurrency audited manifest re-pinning.
  - `GET / POST /api/v1/policies`, `POST /api/v1/policies/{id}/activate`, `POST /api/v1/policies/simulate` (delegation-aware dry-run simulation supporting optional `delegation_parent_agent_id` and `delegation_depth`), and `POST /api/v1/policies/verify-guardrails` (8-case automated pre-activation Rego security guardrail verification suite).
  - `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decide` (approve/reject + execute with revalidation).
  - `GET /api/v1/audit/logs`, `GET /api/v1/audit/verify` (hash-chain integrity check), `GET /api/v1/audit/export` (JSON/CSV), and `GET /api/v1/audit/proof-bundle` (WORM-ready offline-verifiable cryptographic bundle).
  - `GET /api/v1/incidents` — Security incidents, repeated denials, anomaly flags.
  - `GET /api/v1/dashboard/summary` — Aggregated real operational metrics.
  - `GET /api/v1/benchmarks` — Recorded evaluation results from reproducible runs.
  - `GET /api/v1/stream/events` — Server-Sent Events (SSE) stream for live activity & approval queue updates.
  - `GET /api/v1/system/config`, `GET /api/v1/system/slo`, and `GET /api/v1/metrics` — Strictly non-secret live Control Plane posture, operational SLO snapshot (p50/p95/p99 latencies & decision/fail-closed counters), and authenticated bounded-cardinality Prometheus `0.0.4` scrape exposition.

---

## 5. Enterprise Frontend Console Views

Built with **Next.js 16 (App Router), React 19, TypeScript (strict), Tailwind CSS 4**, backed strictly by real Control Plane APIs through an allowlisted server-side proxy (`/api/control-plane/[...path]`) and `HttpOnly; SameSite=Lax` JWT session cookies (`/api/auth/login`, `/api/auth/logout`, `/api/auth/session`):

1. **Overview / Dashboard (`/`)** — Real-time allow/deny/pending counts, active agents, active policy version, OPA health, pending HITL approvals count, and audit chain integrity indicator.
2. **Agents & Identities (`/agents`)** — Agent inventory, roles, allowlisted tools, one-time key issuance disclosure, zero-downtime key rotation, inline least-privilege **Edit Scope** editor (`PATCH /api/v1/agents/{id}/permissions`), atomic **Contain** emergency kill-switch (`POST /api/v1/agents/{id}/contain`), inline audited **Release Quarantine** workflow (`POST /api/v1/agents/{id}/quarantine/release`), and instant key revocation.
3. **Tool Registry (`/tools`)** — Registered tools (built-in, sandboxed, read-only SQL, MCP), strict input/output JSON Schemas, risk tiers, sandbox profiles, manifest SHA-256 hashes, optimistic-concurrency audited **Re-Pin Manifest** workflow (`POST /api/v1/tools/{id}/repin`), and instant enable/disable kill-switch controls.
4. **Policies & Permissions (`/policies`)** — Versioned Rego v1 policy editor, compile-time validation, atomic activation/rollback controls, interactive line-level **Policy Diff Viewer**, and one-click **Verify 8 Guardrails** pre-activation regression panel (`POST /api/v1/policies/verify-guardrails`).
5. **Policy Simulator (`/policies`)** — Delegation-aware dry-run form (select agent, optional delegating parent agent & hop depth, tool, canonical JSON args, simulated session taint, active vs. editor Rego) returning deterministic `ALLOW`/`DENY`/`REQUIRE_APPROVAL`, matched rules, latency, and obligations without executing any tool.
6. **Live Activity & Execution Traces (`/activity`)** — Real-time non-buffering Server-Sent Events (SSE) stream (`/api/v1/stream/events`) + grouped `trace_id` execution waterfalls displaying ordered mediation stages, matched rules, and server-side `ExecutionRun` taint labels.
7. **Human Approval Queue (`/approvals`)** — Pending high-risk actions with pre-redacted canonical arguments, triggered rules, `binding_sha256`, expiry timestamps, mandatory justification notes, and authenticated Approve & Execute / Reject actions.
8. **Security Incidents (`/incidents`)** — Severity-classified (`critical`, `high`, `medium`) security violations aggregated from the append-only audit ledger (SSRF pivots, MCP rug pulls, SQL AST violations, taint denials, auth failures, HITL revalidation denials, breaker trips) with top triggered rules and one-click SOC **Contain Agent** response.
9. **Audit History (`/audit`)** — Filterable, immutable event explorer with on-demand hash-chain verification, signed checkpoint creation, formula-neutralized CSV / verified JSON compliance export (`/api/v1/audit/export`), and downloadable WORM **Proof Bundle (Offline)** (`/api/v1/audit/proof-bundle`).
10. **Benchmarks (`/benchmarks`)** — Structured M1–M4 comparison UI backed directly by append-only `benchmark_runs` displaying suite/split filters, security metrics (`UASR`, `PVPR`, `LTCR`, `FPR`, `SDER`, `Audit`, `HITL`), decomposed p50/p95 latencies (`Policy`, `E2E`, `Sandbox`), artifact paths, and expandable raw JSON manifests.
11. **System Configuration (`/settings`) & Operator Sign-In (`/login`)** — Live **Operational SLOs & Prometheus Telemetry** panel (`/api/v1/system/slo` + `/api/v1/metrics` scrape link) paired with read-only live Control Plane security posture (OPA health, sandbox caps, egress allowlist, notification mode, OTel span-redaction status, CredentialBroker scope names, active redaction pattern labels — zero secrets) plus interactive RBAC login.

---

## 6. Repository Structure

```text
agentshield/
├── ARCHITECTURE.md            # System architecture, diagrams, trust boundaries & data model
├── BENCHMARK.md               # Evaluation methodology & measured M1-M4 results
├── THREAT_MODEL.md            # Assets, trust boundaries, threats & mitigations
├── SECURITY.md                # Security controls, limitations & responsible testing
├── README.md                  # Project overview & setup instructions
├── .gitignore                 # Exclusions & secret protection
├── .gitattributes             # Cross-platform LF normalization
├── .env.example               # Safe environment configuration placeholders
│
├── backend/                   # Python 3.12 / FastAPI Control Plane
│   ├── src/agentshield/
│   │   ├── api/               # REST routers, console routes (SSE/export/proofs/metrics/SLOs), deps, schemas
│   │   ├── auth/              # Agent key HMAC/JWT verification, delegation attenuation, Admin OIDC/RBAC
│   │   ├── gateway/           # Central mediation pipeline, RFC 8785 canonicalizer, circuit breaker
│   │   ├── policy/            # Pluggable PolicyEngine, OPA adapter, versioning & 8-case guardrail suite
│   │   ├── approvals/         # Bound HITL approval state machine & pre-execution revalidation
│   │   ├── sandbox/           # Hardened Docker executor & SSRF-guarded SafeEgressProxy
│   │   ├── credentials/       # Control-plane CredentialBroker (scope isolation + redaction)
│   │   ├── redaction/         # Secret/PII redactor (pre-persistence, export, notify, OTel)
│   │   ├── telemetry/         # OpenTelemetry TelemetryManager, RedactingSpanProcessor & Prometheus MetricsCollector
│   │   ├── audit/             # Append-only hash-chained audit writer, checkpoints & offline proof verifier
│   │   ├── agents/            # Multi-provider runtime (Mock, OpenAI Agents SDK, Anthropic) & GatewayToolClient
│   │   ├── tools/             # Built-in, sandboxed, read-only SQL & governed MCP adapter
│   │   ├── benchmarks/        # Reproducible M1-M4 runner, AgentDojo adapter, metrics & CLI
│   │   ├── notifications/     # Mock, Resend email & SSRF-guarded HMAC-signed webhooks (HITL + security alerts)
│   │   ├── db/                # SQLAlchemy 2.x models & Alembic migrations (0001–0006)
│   │   └── config/            # Pydantic BaseSettings typed configuration
│   └── tests/                 # Unit, integration, authz, sandbox, MCP, HITL, console, OWASP & benchmark tests
│
├── frontend/                  # Next.js 16 App Router + TypeScript + Tailwind CSS 4
│   └── src/
│       ├── app/               # All 11 console views, /api/auth/* cookie routes & allowlisted proxy
│       ├── components/        # Enterprise console shell, PolicyDiffViewer & status badges
│       └── lib/               # Strict TypeScript API client & contracts
│
├── .github/workflows/         # Node 24-native automated CI security & quality gates (`ci.yml`)
├── docs/                      # Operational runbooks (`DISASTER_RECOVERY.md`)
├── policies/                  # Rego v1 policies & `opa test` unit suites
├── sandboxes/                 # Hardened non-root Alpine Docker tool runner (`python-runner/`)
├── benchmarks/                # Disjoint dev/held_out synthetic & AgentDojo suites + published JSONL results
└── infra/                     # Docker Compose (Postgres 16, OPA 1.4.2, Jaeger) & backup scripts
```

---

## 7. Implementation Status Matrix

| Component | Status | Notes |
|---|---|---|
| Core technical & security documentation | **Completed** | `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SECURITY.md`, `BENCHMARK.md`, `docs/DISASTER_RECOVERY.md` |
| Control Plane API & PostgreSQL 16 + Alembic | **Implemented** | FastAPI app (`backend/`), `infra/docker-compose.yml`, migrator vs. restricted `agentshield_app` & `agentshield_readonly` roles, migrations `0001`–`0006`, verified backup/restore scripts |
| Agent Identity, Scope Governance & Admin RBAC | **Implemented** | Rotatable/expirable/revocable HMAC-SHA256 agent keys (`agent_keys`), `X-Agent-ID` mismatch defense, audited runtime least-privilege scope editing (`PATCH /api/v1/agents/{id}/permissions`), salted `scrypt` + HS256 JWT (`HttpOnly; SameSite=Lax` console cookie) & pluggable Auth0 OIDC RS256 JWKS with 4-role RBAC (`viewer`, `operator`, `approver`, `security_admin`) |
| Idempotency, Quotas & Session Taint Tracking | **Implemented** | `Idempotency-Key` deduplication (`200` + `202` approvals) & `409` conflict guard, PostgreSQL sliding-window rate/token quotas (`429`), server-side `ExecutionRun` taint propagation & cross-agent run-hijack blocking |
| Schema Validation, Canonicalization & Redaction | **Implemented** | Strict Pydantic v2 (`extra="forbid"`), RFC 8785 canonicalizer, `sqlglot` read-only SQL AST allowlist, strengthened `RedactionPipeline` across audit, export, notifications, and OTel spans |
| Append-Only Audit Log, Checkpoints & Offline Proofs | **Implemented** | PostgreSQL `REVOKE UPDATE/DELETE` + immutability triggers on `audit_logs` & `audit_checkpoints`, SHA-256 hash chain, HMAC-SHA256 signed anchors, `/api/v1/audit/verify`, formula-neutralized CSV/JSON `/api/v1/audit/export`, and WORM-ready `/api/v1/audit/proof-bundle` + offline verifier (`python -m agentshield.audit.verifier`) |
| Policy Engine (`OPAPolicyEngine` + Rego v1) & Guardrails | **Implemented** | OPA 1.4.2 (`infra/docker-compose.yml`), `policies/agentshield/authz.rego`, immutable `policy_versions`, atomic activate/rollback, Rego Diff Viewer, delegation-aware `/api/v1/policies/simulate`, 8-case pre-activation security guardrail suite (`POST /api/v1/policies/verify-guardrails`), `sandbox_runner` role rule, fail-closed outage handling |
| Hardened Docker Tool Sandbox & Egress Proxy | **Implemented** | `sandboxes/python-runner/` (UID `65532`, `--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--pids-limit`, SIGKILL timeout, unconditional removal), `SafeEgressProxy` (post-DNS IP blocklist, IP pinning + SNI, redirect re-validation), `CredentialBroker`, AST-validated `QuerySyntheticFinanceSQL` |
| Governed MCP Adapter & Audited Re-Pinning | **Implemented** | Official MCP SDK (`mcp==1.30.0`) adapter (`GovernedMCPTool`) with runtime RFC 8785 SHA-256 manifest pinning against rug-pull mutations, optimistic-concurrency audited manifest re-pinning (`POST /api/v1/tools/{id}/repin`), and admin tool kill-switch (`PATCH /api/v1/tools/{id}/enabled`) |
| Bound HITL Approval Workflow & Notifications | **Implemented** | Server-side `approvals` state machine (`202` pause, agent-scoped polling, RFC 8785 `binding_sha256`, TTL expiry `410`, separation of duties `403`, atomic single-use `APPROVED -> EXECUTING` lock `409`, mandatory pre-execution revalidation), `NotificationDispatcher` (mock, Resend authenticated-UI links, SSRF-guarded HMAC-SHA256 webhooks for HITL, circuit-breaker & SOC containment alerts) |
| Multi-Provider Governed Agent Runtime | **Implemented** | Unified `run_governed_agent()` (`agents/providers.py`) supporting deterministic zero-cost `mock` (`ScriptedModel`), `openai` (OpenAI Agents SDK `0.30.0`), and `anthropic` (typed Messages API tool-use adapter) + HTTP delegated parent-to-child workflow (`GatewayToolClient.issue_delegation()`) |
| Enterprise Frontend Console (Next.js 16 / TS / Tailwind) | **Implemented** | Overview, Live Activity SSE (`/activity`), Approval Queue (`/approvals`), Security Incidents with SOC Contain (`/incidents`), Agents & Keys with Edit Scope, Contain & Release Quarantine (`/agents`), Tool Registry with Audited Re-Pin (`/tools`), Policies & Delegation-Aware Simulator + Diff + 8-Guardrail Verifier (`/policies`), Audit History + Proof Bundle Export (`/audit`), Benchmarks (`/benchmarks`), System Config + Live SLOs & Prometheus Telemetry (`/settings`), Operator Login (`/login`), `HttpOnly` JWT cookie auth, strict CSP & HTTP security headers |
| Prometheus Telemetry, OpenTelemetry/Jaeger, Node 24 CI & DR | **Implemented** | Bounded-cardinality authenticated Prometheus `0.0.4` (`GET /api/v1/metrics`) & live SLO snapshot (`GET /api/v1/system/slo`), local Jaeger (`1.63.0`), `TelemetryManager` with mandatory `RedactingSpanProcessor` + `RedactingSpanExporter` & loopback-only default, Node 24-native 5-job GitHub Actions CI (`.github/workflows/ci.yml`), OWASP LLM/Web test matrix, verified Postgres backup/restore scripts & `docs/DISASTER_RECOVERY.md` |
| Reproducible Security & Latency Benchmarks | **Implemented** | Synthetic Enterprise Suite (`dev` 12 + frozen `held_out` 16) + AgentDojo-aligned suite (`held_out` 6) across M1–M4, live OTel latency decomposition, immutable `benchmarks/results/published/` JSONL manifests, PostgreSQL `benchmark_runs` persistence, `/benchmarks` UI table, and automated zero-fabrication CI verification |
| Multi-Agent Delegation Attenuation, Circuit Breaker & SOC Containment | **Implemented** | HS256-signed delegation tokens (`POST /api/v1/gateway/delegations`, `X-Delegation-Token`) with live DB ancestor revalidation, strict OPA tool/role intersection, cycle/depth caps, bidirectional taint sharing, automated denial-burst quarantine (`AGENT_CIRCUIT_BREAKER_TRIPPED`) + alerting, atomic SOC emergency containment (`POST /api/v1/agents/{id}/contain`), and `security_admin`-only audited release (`POST /api/v1/agents/{id}/quarantine/release`) |
