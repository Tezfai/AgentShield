# AgentShield

**Enterprise AI Agent Security & Governance Control Plane**

> **Core Architectural Principle:**
> **AI agents reason, plan, and propose actions. Deterministic security infrastructure authorizes, restricts, validates, and enforces those actions.**

---

## Project Status

**Current Milestone:** **Phase 2 Complete — Core Control Plane, OPA/Rego Deterministic Policy Engine, Policy Versioning & Initial Enterprise Console.**

- **Control Plane & Persistence:** FastAPI async API, PostgreSQL 16 (`infra/docker-compose.yml`) with separate migration (`agentshield_migrator`) and least-privilege runtime (`agentshield_app`) roles, Alembic migrations, strict Pydantic v2 validation, RFC 8785 JSON canonicalizer, and pre-persistence `RedactionPipeline`.
- **Agent Identity & Mediation:** 256-bit peppered HMAC-SHA256 agent keys (`agent_keys`), `X-Agent-ID` spoofing defense, instant revocation, manifest-pinned built-in tools, and OpenAI Agents SDK sample harness (`MathBot`) with a zero-cost deterministic `ScriptedModel` adapter.
- **Deterministic Policy Engine:** Hardened OPA 1.4.2 (`openpolicyagent/opa:1.4.2-static`) enforcing Rego v1 default-deny tri-state decisions (`ALLOW` / `DENY` / `REQUIRE_APPROVAL`), immutable `policy_versions` with single-active DB constraint, isolated draft compilation & dry-run simulation, atomic activation/rollback, and fail-closed outage behavior.
- **Tamper-Evident Auditing:** Append-only `audit_logs` enforced by both PostgreSQL role revocation (`REVOKE UPDATE, DELETE`) and a `BEFORE UPDATE OR DELETE` trigger, sequential advisory-locked SHA-256 hash chain, and cryptographic `/api/v1/audit/verify`.
- **Enterprise Frontend Console:** Next.js 16 (App Router) + React 19 + TypeScript + Tailwind CSS 4 console covering Overview, Agents & Keys, Tool Registry, Policies & Simulator, and Audit History via an allowlisted server-side API proxy.
- **Upcoming:** Auth hardening (key rotation, JWT/OIDC RBAC), idempotency, rate/token quotas, runtime session taint tracking, hardened Docker tool sandboxing & MCP, HITL approval workflows, OpenTelemetry/Jaeger, and reproducible security benchmarks.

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
| [`DECISIONS.md`](DECISIONS.md) | Architectural Decision Records (`ADR-001`–`ADR-009`), alternatives evaluated, and tradeoffs. |
| [`ROADMAP.md`](ROADMAP.md) | Phased implementation milestones, dependencies, and verification criteria. |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Assets, trust boundaries, attacker profiles, 14 threat scenarios, mitigations, and residual risks. |
| [`SECURITY.md`](SECURITY.md) | Implemented & planned security controls, honest mechanism limitations, incident response, and responsible testing rules. |
| [`BENCHMARK.md`](BENCHMARK.md) | Evaluation methodology, 4 defense configurations, metric formulas, `dev`/`held_out` split, and results registry. |
| [`.env.example`](.env.example) | Complete environment configuration template with safe placeholders only. |

---

## Local Setup & Verification

Prerequisites: **Python 3.12+**, **`uv`**, **Node.js 22+**, and **Docker Compose**.

```bash
# 1. Start local PostgreSQL 16 (127.0.0.1:5432) and OPA 1.4.2 (127.0.0.1:8181)
docker compose -f infra/docker-compose.yml up -d

# 2. Run Rego v1 policy unit tests
docker run --rm -v "$PWD/policies:/policies:ro" openpolicyagent/opa:1.4.2-static test /policies -v

# 3. Install locked backend dependencies & apply Alembic migrations (dev + test DBs)
cd backend && uv sync --extra dev
uv run alembic upgrade head
DATABASE_MIGRATION_URL="postgresql+asyncpg://agentshield_migrator:agentshield_local_migrator_dev@127.0.0.1:5432/agentshield_test" \
  uv run alembic upgrade head

# 4. Run full backend verification (unit, PostgreSQL + OPA security, Agents SDK, lint, mypy, bandit)
uv run pytest -v
uv run ruff check src tests
uv run mypy src tests
uv run bandit -c pyproject.toml -r src

# 5. Start FastAPI Control Plane locally
uv run uvicorn agentshield.api.app:app --host 127.0.0.1 --port 8000

# 6. Verify & run Next.js TypeScript Enterprise Console (in a second terminal)
cd ../frontend && npm ci
npx tsc --noEmit && npm run lint && npm run build
npm run dev
```

For custom secrets or live LLM credentials, copy `.env.example` to `.env` (gitignored — never commit `.env`). Local tests run deterministically with `LLM_PROVIDER=mock` and zero external API spend.

---

## Security & Responsible Testing

AgentShield security tests and benchmarks run **exclusively against local synthetic enterprise environments with fake canary data**. Never run adversarial experiments against production systems, real personal/corporate data, or unauthorized external endpoints. See [`SECURITY.md`](SECURITY.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md) for complete rules and explicit limitations.
