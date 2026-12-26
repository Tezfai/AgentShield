# AgentShield Implementation Roadmap

This roadmap tracks implementation milestones, dependencies, verification gates, and current progress across Phases 1–8. See [DECISIONS.md](DECISIONS.md) for architectural rationale.

---

## Progress Overview

| Phase | Name | Status | Dependencies |
|---|---|---|---|
| **Phase 1** | Core Control Plane, Identity Foundation & Sample Agent/Tool | **Completed** | PostgreSQL 16 |
| **Phase 2** | Deterministic Policy Engine (OPA/Rego), Versioning & Initial UI | **Completed** | Phase 1 + OPA 1.4.2 |
| **Phase 3** | Auth Hardening, Quotas, Idempotency & Session Taint Tracking | **Completed** | Phase 2 |
| **Phase 4** | Hardened Docker Sandbox Isolation, Egress Proxy & MCP Adapter | **Completed** | Phase 3 |
| **Phase 5** | Cryptographically Bound HITL Approval Workflow & Notifications | **Completed** | Phase 4 |
| **Phase 6** | Full Enterprise Frontend Console (11 Views), SSE, Export & Cookie Auth | **Completed** | Phase 5 |
| **Phase 7** | OpenTelemetry/Jaeger, Security Hardening & OWASP/CI Gates | **Next** | Phase 6 |
| **Phase 8** | Reproducible Benchmarks (Synthetic Suite + AgentDojo) & Tuning | Planned | Phase 7 |

---

## Detailed Milestone Plan

### Phase 1: Core Control Plane, Identity Foundation & Sample Agent/Tool — **Completed**

- **Scope:** Local PostgreSQL 16 (`infra/docker-compose.yml`) with separate migration & restricted runtime roles; FastAPI + SQLAlchemy 2.x + Alembic; core tables (`agents`, `agent_keys`, `tools`, `execution_runs`, append-only `audit_logs` with DB immutability trigger + SHA-256 hash chain); peppered HMAC-SHA256 agent key auth & `X-Agent-ID` mismatch checks; strict Pydantic schemas & RFC 8785 canonicalizer; default-deny mediation gateway; pre-persistence `RedactionPipeline`; built-in typed tools (`AddNumbers`, `LookupCatalog`, default-denied `DeleteSyntheticRecord`); OpenAI Agents SDK `MathBot` harness with deterministic `ScriptedModel`.
- **Verification:** Automated Pytest unit/integration/DB-immutability suite, `ruff`, `mypy --strict`, `bandit`.

### Phase 2: Deterministic Policy Engine (OPA/Rego), Versioning & Initial UI — **Completed**

- **Scope:** Hardened OPA 1.4.2 sidecar (`infra/docker-compose.yml`), Rego v1 default-deny authorization bundle (`policies/agentshield/authz.rego`) + `opa test` suite; immutable `policy_versions` table with single-active PostgreSQL partial unique index; `OPAPolicyEngine` & `PolicyService` with isolated compile validation, atomic activate/rollback, dry-run simulation (`/api/v1/policies/simulate`), and fail-closed outage handling; `/api/v1/dashboard/summary`; Next.js 16 + TypeScript + Tailwind CSS 4 console (Overview, Agents & Keys, Tool Registry, Policies & Simulator, Audit History) via an allowlisted server-side API proxy.
- **Verification:** `opa test` (9/9), Pytest (17/17), `ruff`, `mypy --strict`, `bandit`, `tsc --noEmit`, `eslint`, `next build`, and live full-stack end-to-end smoke test.

### Phase 3: Auth Hardening, Quotas, Idempotency & Session Taint Tracking — **Completed**

- **Scope:**
  - Full Agent Identity lifecycle: multi-key rotation with grace windows, key expiration (`expires_at`), and instant revocation.
  - Admin Authentication & RBAC: `admin_users` table with salted password hashing + HS256 JWT issuer (`POST /api/v1/auth/login`), pluggable Auth0 OIDC (RS256 JWKS) verifier, and 4 RBAC roles (`viewer`, `operator`, `approver`, `security_admin`).
  - Idempotency & anti-replay enforcement (`Idempotency-Key` + request hash conflict `409`).
  - PostgreSQL-backed per-agent sliding-window rate limits and token budgets (`429` + `QUOTA_EXCEEDED` audit event).
  - Server-side deterministic **Session Taint Tracking** (`execution_runs` taint propagation from confidential tool reads into live OPA `PolicyInput`, blocking subsequent unauthorized external egress).
  - Signed periodic `audit_checkpoints` table (`HMAC-SHA256` with `AUDIT_SIGNING_KEY`) verified by `/api/v1/audit/verify`.
- **Acceptance Criteria:** Replaying an `Idempotency-Key` returns cached outcome without re-executing; mismatched args return `409`; exceeding rate limits returns `429`; reading a synthetic `confidential` resource taints the run so OPA deterministically blocks a subsequent outbound tool call; checkpoint signatures verify cleanly.

### Phase 4: Hardened Docker Sandbox Isolation, Egress Proxy & MCP Adapter — **Completed**

- **Scope:** Hardened ephemeral Docker tool runner (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--pids-limit`, non-root UID, CPU/RAM/timeout caps); Control-plane `CredentialBroker`; allowlisted Egress Proxy enforcing post-DNS IP + redirect SSRF blocks; governed MCP client adapter (Official MCP SDK) with SHA-256 manifest pinning; parameterized/AST-validated read-only SQL tool.
- **Acceptance Criteria:** Hung/abusive sandbox containers killed at timeout; SSRF test suite (loopback, RFC1918, `169.254.169.254`, redirects) blocked 100%; mutated MCP tool manifest fails closed.

### Phase 5: Cryptographically Bound HITL Approval Workflow & Notifications — **Completed**

- **Scope:** Server-side `approvals` state machine (`PENDING -> APPROVED -> EXECUTING -> EXECUTED / FAILED / REJECTED / EXPIRED`), cryptographic `binding_sha256`, TTL expiry, atomic single-use execution, mandatory pre-execution revalidation of agent status & active policy, RBAC separation of duties, `NotificationDispatcher` (mock, Resend email linking strictly to authenticated UI, HMAC-signed SSRF-guarded webhooks), and Approval Queue UI.
- **Acceptance Criteria:** Destructive calls pause with `202 PENDING`, execute once only upon authenticated approval + revalidation, and reject replay (`409`), expiry (`410`), and post-revocation execution.

### Phase 6: Complete Enterprise Frontend Console & Live Observability UI — **Completed**

- **Scope:** Complete all 11 enterprise views (Overview, Live Activity & Execution Traces SSE, Approval Queue, Security Incidents, Agents & Keys with Rotate/Suspend/Activate, Tool Registry with Kill-Switch, Policies & Simulator with interactive Rego Diff Viewer, Audit History with Signed Checkpoints & formula-safe CSV/JSON Export, Benchmarks UI backed by append-only `benchmark_runs`, System Configuration secret-zero posture), interactive Operator Login (`/login`) storing signed JWT strictly in an `HttpOnly; SameSite=Lax` cookie via Next.js server routes, non-buffering SSE proxy streaming, and strict CSP + HTTP security headers on both FastAPI and Next.js.
- **Verification:** `opa test` (11/11), Pytest (41/41), `ruff`, `mypy --strict` (66 files), `bandit` (0 issues), `tsc --noEmit`, `eslint`, `next build`, `npm audit` (0 vulnerabilities), and live full-stack smoke test verifying all 11 routes, CSP headers, proxy allowlist, CSV export, SSE stream, and `HttpOnly` JWT cookie login/session/logout.

### Phase 7: OpenTelemetry, Security Hardening & CI/CD Gates

- **Scope:** OpenTelemetry instrumentation across FastAPI, Agents SDK, OPA, DB, and Sandbox exporting redacted spans to local Jaeger; custom OTel Span Redaction Processor tests; GitHub Actions CI pipeline (`ruff`, `mypy`, `pytest`, `opa test`, `tsc`, `eslint`, `next build`, `bandit`, dependency audit); disaster recovery runbook.

### Phase 8: Reproducible Benchmarks, Evaluation & Refinement

- **Scope:** Containerized synthetic enterprise environment (`dev` vs. `held_out` scenario splits) + AgentDojo adapter comparing all 4 defense configurations (`M1`–`M4`); archive immutable raw JSONL artifacts; populate `BENCHMARK.md` and Benchmarks UI view strictly from measured results.
