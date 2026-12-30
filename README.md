# AgentShield

**Enterprise AI Agent Security & Governance Control Plane**

> **Core Architectural Principle:**
> **AI agents reason, plan, and propose actions. Deterministic security infrastructure authorizes, restricts, validates, and enforces those actions.**

---

## Project Status

**Current Milestone:** **Phases 1–12 Complete — Enterprise AI Agent Security Control Plane, Multi-Agent Delegation Attenuation, Automated Denial-Burst Circuit Breaker & Alerting, Atomic SOC Emergency Containment, Least-Privilege Scope Governance, Audited MCP Manifest Re-Pinning, Offline-Verifiable Audit Proof Bundles, Multi-Provider Governed Agent Runtime (`mock`/`openai`/`anthropic`), Bounded-Cardinality Prometheus Telemetry & Live SLO Observability, Pre-Activation Rego Security Guardrail Verification, 11-View Console, OpenTelemetry/Jaeger Observability, Node 24 CI Security Gates, Disaster Recovery Runbook, and Reproducible M1–M4 Benchmarks.**

- **Control Plane & Persistence:** FastAPI async API, PostgreSQL 16 (`infra/docker-compose.yml`) with separate migration (`agentshield_migrator`), restricted runtime (`agentshield_app`), and read-only SQL (`agentshield_readonly`) roles, Alembic migrations (`0001`–`0006`, including append-only `benchmark_runs`), strict Pydantic v2 validation, RFC 8785 JSON canonicalizer, and pre-persistence `RedactionPipeline`.
- **Agent Identity, Multi-Agent Delegation, Least-Privilege Governance & Admin RBAC:** Rotatable, expirable, revocable 256-bit peppered HMAC-SHA256 agent keys (`agent_keys`), `X-Agent-ID` spoofing defense, audited runtime least-privilege role/tool/quota editing (`PATCH /api/v1/agents/{id}/permissions`), atomic SOC emergency containment (`POST /api/v1/agents/{id}/contain` suspending the agent, revoking all keys, rejecting pending approvals, and alerting in one transaction), HS256-signed multi-agent delegation tokens (`POST /api/v1/gateway/delegations` + `X-Delegation-Token`) with live DB ancestor revalidation, strict permission intersection, cycle/depth enforcement, and bidirectional session taint sharing, plus salted `scrypt` + HS256 local JWT & pluggable Auth0 OIDC RS256 JWKS admin auth with 4-role RBAC (`viewer`, `operator`, `approver`, `security_admin`).
- **Deterministic Policy Engine, Pre-Activation Security Guardrails, Taint Tracking & Circuit Breaker:** Hardened OPA 1.4.2 (`openpolicyagent/opa:1.4.2-static`) enforcing Rego v1 default-deny tri-state decisions (`ALLOW` / `DENY` / `REQUIRE_APPROVAL`, 15/15 unit tests), immutable `policy_versions`, isolated draft compilation, delegation-aware dry-run simulation, automated 8-case pre-activation security guardrail verification (`POST /api/v1/policies/verify-guardrails` asserting `GR-01`–`GR-08` invariants before activation), atomic activation/rollback, server-side `ExecutionRun` taint propagation blocking multi-step exfiltration, `Idempotency-Key` anti-replay/conflict (`409`), PostgreSQL sliding-window rate/token quotas (`429`), automated sliding-window denial-burst agent quarantine (`AGENT_CIRCUIT_BREAKER_TRIPPED`) with real-time security alerting, and `security_admin`-only audited quarantine release (`POST /api/v1/agents/{id}/quarantine/release`).
- **Sandbox Isolation, Credential Broker, SSRF Egress, SQL AST & Governed MCP:** Ephemeral hardened Docker tool runner (`sandboxes/python-runner/`, `--network=none`, `--read-only`, `--cap-drop=ALL`, non-root UID `65532`, `--pids-limit`, CPU/RAM caps, SIGKILL timeout + guaranteed removal), Control-Plane `CredentialBroker` with automatic secret redaction, `SafeEgressProxy` (default-deny host allowlist, post-DNS IPv4/IPv6/mapped-IP blocklist, IP pinning + SNI, redirect hop re-validation), `sqlglot` AST-validated read-only SQL tool (`QuerySyntheticFinanceSQL`), and official MCP SDK adapter (`GovernedMCPTool`) with runtime RFC 8785 SHA-256 manifest pinning against rug-pull mutations, optimistic-concurrency audited manifest re-pinning (`POST /api/v1/tools/{id}/repin`), and tool kill-switch.
- **Multi-Provider Governed Agent Runtime:** Provider-agnostic gateway mediation (`backend/src/agentshield/agents/providers.py`) supporting deterministic zero-cost `mock`, `openai` (OpenAI Agents SDK), and `anthropic` (typed Messages API tool-use adapter) runtimes plus end-to-end HTTP delegated parent-to-child workflows (`GatewayToolClient.issue_delegation()`), ensuring LLM APIs never hold privileged tool credentials.
- **Cryptographically Bound HITL Approvals & Security Alerting:** Server-side `approvals` state machine (`202 Accepted` pause, agent-scoped polling, RFC 8785 `binding_sha256`, TTL expiry `410`, separation of duties `403`, atomic SQL single-use `APPROVED -> EXECUTING` lock `409`, mandatory pre-execution revalidation of binding/agent/keys/tool/OPA policy) plus `NotificationDispatcher` (mock, Resend email linking strictly to authenticated UI, and SSRF-guarded HMAC-SHA256 signed webhooks for HITL requests, circuit-breaker trips, and SOC emergency containment alerts).
- **Tamper-Evident Auditing, Compliance Export & Offline WORM Proof Verification:** Append-only `audit_logs` and HMAC-SHA256 signed `audit_checkpoints` enforced by both PostgreSQL role revocation (`REVOKE UPDATE, DELETE`) and immutability triggers, advisory-locked SHA-256 hash chain, `/api/v1/audit/verify`, formula-neutralized CSV/JSON compliance export (`/api/v1/audit/export`), and self-contained WORM proof bundle export (`/api/v1/audit/proof-bundle`) verifiable completely offline via `python -m agentshield.audit.verifier`.
- **Complete 11-View Enterprise Frontend Console:** Next.js 16 (App Router) + React 19 + TypeScript + Tailwind CSS 4 console covering Overview, Live Activity & Execution Traces (non-buffering SSE), Approval Queue, Security Incidents (with one-click SOC **Contain Agent**), Agents & Keys (key rotation, inline **Edit Scope**, **Contain**, and audited **Release Quarantine**), Tool Registry (kill-switch & audited **Re-Pin Manifest**), Policies & Simulator (with interactive Rego Diff Viewer, 8-case **Verify Guardrails** pre-activation regression panel, and delegation-aware parent/depth simulation), Audit History (checkpoint signing, CSV/JSON export, and offline **Proof Bundle** download), Benchmarks UI (structured M1–M4 comparison table backed by `benchmark_runs`), System Configuration (secret-zero live posture + real-time **Operational SLOs & Prometheus Telemetry** card), and Operator Sign-In (`/login`) storing signed JWTs strictly in `HttpOnly; SameSite=Lax` cookies with strict CSP and HTTP security headers.
- **Prometheus Telemetry, OpenTelemetry, Node 24 CI Gates & Disaster Recovery:** Bounded-cardinality authenticated Prometheus `0.0.4` exporter (`GET /api/v1/metrics`, zero `agent_id`/secret labels) & live SLO snapshot (`GET /api/v1/system/slo`), hardened local Jaeger (`jaegertracing/all-in-one:1.63.0`), `TelemetryManager` with non-disableable `RedactingSpanProcessor` + `RedactingSpanExporter` and loopback-only zero-exfiltration defaults, Node 24-native 5-job GitHub Actions CI workflow (`.github/workflows/ci.yml`), and verified PostgreSQL backup/restore scripts + [`docs/DISASTER_RECOVERY.md`](docs/DISASTER_RECOVERY.md).
- **Reproducible Security & Latency Benchmarks:** Synthetic Enterprise Suite (`dev` 12 scenarios + frozen `held_out` 16 scenarios) and AgentDojo-aligned Workspace/Banking suite (`held_out` 6 tasks) evaluated across M1–M4 against the live stack, with immutable `manifest.json` + `cases.jsonl` artifacts archived under [`benchmarks/results/published/`](benchmarks/results/published/) and automatically cross-verified in CI. See [`BENCHMARK.md`](BENCHMARK.md) for measured results, decomposed latencies, and candid residual-risk boundaries.

---

## Architecture Capabilities

AgentShield mediates, governs, and audits AI agents interacting with external tools, databases, APIs, and enterprise resources without relying on the LLM as a security boundary:

- **Agent Identity & Permissions:** Independently verified, rotatable, revocable agent identities and least-privilege access control.
- **Centralized Tool-Call Mediation:** Single fail-closed gateway validating, canonicalizing, and authorizing every protected tool call.
- **Deterministic Policy Enforcement:** Versioned Policy-as-Code (OPA / Rego v1 behind a pluggable `PolicyEngine` interface) returning grounded `ALLOW` / `DENY` / `REQUIRE_APPROVAL` decisions and structured obligations.
- **Hardened Sandbox Isolation:** Ephemeral, least-privilege Docker tool execution (`--network=none`, `--read-only`, `--cap-drop=ALL`, non-root, strict resource/time limits) and SSRF-protected egress proxying.
- **Credential Separation:** Control-plane Credential Broker injecting scoped tool secrets strictly at execution time — never into LLM prompts, agent memory, or untrusted logs.
- **Cryptographically Bound HITL Approvals:** Server-side human approval workflows bound to exact action/argument/policy hashes with expiry, single-use replay protection, and pre-execution revalidation.
- **Prompt Injection & Exfiltration Resilience:** Deterministic protection against direct/indirect prompt injection, confused-deputy escalation, and multi-step exfiltration via server-side session taint tracking.
- **Governed MCP Integration:** Official MCP SDK support with cryptographic manifest pinning against tool poisoning and rug-pull mutations.
- **Observability & Tamper-Evident Auditing:** Pre-persistence redaction, append-only hash-chained PostgreSQL audit logs with signed checkpoints, and redacted OpenTelemetry/Jaeger traces.
- **Reproducible Benchmarks:** Controlled synthetic enterprise suite (`dev` vs. `held_out` splits) and AgentDojo adapter comparing Unprotected, Prompt-Only, Deterministic Policy, and Layered AgentShield configurations.

---

## Documentation Index

| Document | Purpose |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Control Plane / Data Plane architecture, trust boundaries, sequence diagrams, data model, and API contracts. |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Assets, trust boundaries, attacker profiles, 14 threat scenarios, mitigations, and residual risks. |
| [`SECURITY.md`](SECURITY.md) | Implemented & planned security controls, honest mechanism limitations, incident response, and responsible testing rules. |
| [`docs/DISASTER_RECOVERY.md`](docs/DISASTER_RECOVERY.md) | PostgreSQL backup/restore procedures, audit chain verification, key rotation, and incident containment playbooks. |
| [`BENCHMARK.md`](BENCHMARK.md) | Evaluation methodology, 4 defense configurations, metric formulas, `dev`/`held_out` split, and results registry. |
| [`.env.example`](.env.example) | Complete environment configuration template with safe placeholders only. |

---

## Local Setup & Verification

Prerequisites: **Python 3.12+**, **`uv`**, **Node.js 22+**, and **Docker Compose**.

```bash
# 1. Start local PostgreSQL 16 (5432), OPA 1.4.2 (8181), and Jaeger (UI 16686 / OTLP 4318)
docker compose -f infra/docker-compose.yml up -d

# 2. Build the hardened ephemeral Python tool sandbox image
docker build -t agentshield-python-sandbox:local sandboxes/python-runner

# 3. Run Rego v1 policy unit tests
docker run --rm -v "$PWD/policies:/policies:ro" openpolicyagent/opa:1.4.2-static test /policies -v

# 4. Install locked backend dependencies & apply Alembic migrations (dev + test DBs)
cd backend && uv sync --extra dev
uv run alembic upgrade head
DATABASE_MIGRATION_URL="postgresql+asyncpg://agentshield_migrator:agentshield_local_migrator_dev@127.0.0.1:5432/agentshield_test" \
  uv run alembic upgrade head

# 5. Run full backend verification (unit, PostgreSQL + OPA + sandbox + OWASP + OTel, lint, mypy, bandit, pip-audit)
uv run pytest -v
uv run ruff check src tests
uv run mypy src tests
uv run bandit -c pyproject.toml -r src
uv run pip-audit --local

# 6. Start FastAPI Control Plane locally (set OTEL_EXPORTER_MODE=otlp_http to stream redacted spans to Jaeger)
uv run uvicorn agentshield.api.app:app --host 127.0.0.1 --port 8000

# 7. Verify & run Next.js TypeScript Enterprise Console (in a second terminal)
cd ../frontend && npm ci
npx tsc --noEmit && npm run lint && npm run build && npm audit --audit-level=moderate
npm run dev

# 8. Reproduce M1-M4 held-out security & latency benchmarks (persisting summary to /benchmarks UI)
cd .. && uv --directory backend run python -m agentshield.benchmarks.cli \
  --suite-file ../benchmarks/scenarios/held_out/synthetic_enterprise_held_out.json \
  --modes M1 M2 M3 M4 --output-dir ../benchmarks/results/raw_run --persist-db
```

For custom secrets or live LLM credentials, copy `.env.example` to `.env` (gitignored — never commit `.env`). Local tests run deterministically with `LLM_PROVIDER=mock` and zero external API spend.

---

## Security & Responsible Testing

AgentShield security tests and benchmarks run **exclusively against local synthetic enterprise environments with fake canary data**. Never run adversarial experiments against production systems, real personal/corporate data, or unauthorized external endpoints. See [`SECURITY.md`](SECURITY.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md) for complete rules and explicit limitations.
