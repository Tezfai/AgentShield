# Architectural Decision Records (DECISIONS.md)

This document records the core architectural and technology decisions for AgentShield, including alternatives evaluated, security tradeoffs, and rationale.

---

## Decision Index

| ID | Title | Status |
|---|---|---|
| [ADR-001](#adr-001-policy-engine--opa-rego-primary-with-pluggable-interface) | Policy Engine: OPA (Rego) Primary with Pluggable Interface | **Implemented (Phase 2 — OPA 1.4.2 + Rego v1)** |
| [ADR-002](#adr-002-agent-orchestration--openai-agents-sdk-with-deterministic-scripted-harness) | Agent Orchestration: OpenAI Agents SDK + Deterministic Scripted Harness | **Implemented (Phase 1)** |
| [ADR-003](#adr-003-control-plane--data-plane-topology--hardened-docker-sandbox-isolation) | Control/Data Plane Topology & Hardened Docker Sandbox Isolation | **Implemented (Gateway Phase 1; Hardened Docker Sandbox & Egress Proxy Phase 4)** |
| [ADR-004](#adr-004-persistence--postgresql-16--sqlalchemy-2x--alembic-single-authoritative-model) | Persistence: PostgreSQL 16 + SQLAlchemy 2.x + Alembic & Single Authoritative Policy Model | **Implemented (Phases 1–5)** |
| [ADR-005](#adr-005-identity--auth--peppered-hmac-agent-keys--oidcjwt-admin-rbac) | Identity & Auth: Peppered HMAC/JWT Agent Keys + Pluggable OIDC/Auth0 Admin RBAC | **Implemented (Phases 1, 3 & 5)** |
| [ADR-006](#adr-006-frontend--nextjs-app-router--typescript--tailwind-css--rest--sse) | Frontend: Next.js App Router + TypeScript + Tailwind CSS + Typed REST & SSE | **6 Views Implemented (Phases 2 & 5); Full Console Phase 6** |
| [ADR-007](#adr-007-security-first-phase-sequencing--identity--default-deny-foundation-early) | Security-First Phase Sequencing: Identity & Default-Deny Mediation in Phase 1 | **Implemented (Phase 1)** |
| [ADR-008](#adr-008-observability-notifications-redis-mcp--external-tracing-boundaries) | Observability (OTel/Jaeger), Notifications (Resend/Webhooks), Defer Redis & External SaaS Tracing, Governed MCP | **MCP Pinning (Phase 4) & Notifications (Phase 5) Implemented; OTel Phase 7** |
| [ADR-009](#adr-009-reproducible-security-benchmarking--synthetic-enterprise-suite--agentdojo-adapter) | Security Evaluation: Synthetic Enterprise Suite (Dev/Held-Out Split) + AgentDojo Adapter | Accepted (Target Phase 8) |

---

## ADR-001: Policy Engine — OPA (Rego) Primary with Pluggable Interface

- **Status:** Implemented (Phase 2)
- **Context:** AgentShield requires deterministic, repeatable, argument-level authorization returning tri-state decisions (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`), grounded rule identifiers, and structured execution obligations.
- **Options Considered:**
  1. **OPA (Rego v1) + `PolicyEngine` protocol:** Native arbitrary JSON input/output, rich built-in functions (numeric/string bounds, CIDR matching, set comprehensions, URL inspection), single-query tri-state decisions with obligations, isolated draft compilation/simulation, and native `opa test` unit testing.
  2. **Amazon Cedar:** Sub-millisecond Rust evaluation and strong entity-relationship RBAC/ABAC typing, but binary `Allow`/`Deny` semantics only (requiring workarounds for `REQUIRE_APPROVAL` and obligations) and restricted arbitrary JSON payload inspection.
  3. **Custom Python rule evaluator:** Avoided due to weaker policy isolation and enterprise auditability.
- **Decision:** Define a pluggable `PolicyEngine` protocol (`evaluate(PolicyInput) -> PolicyDecision`) and adopt **OPA 1.4.2 (Rego v1)** as the primary engine with strict fail-closed error handling. Cedar remains a viable optional adapter for future comparative latency evaluation.

---

## ADR-002: Agent Orchestration — OpenAI Agents SDK with Deterministic Scripted Harness

- **Status:** Implemented (Phase 1)
- **Context:** AgentShield needs realistic multi-turn agent tool-calling orchestration while ensuring unit, integration, and security regression tests execute deterministically at zero external API cost.
- **Decision:** Adopt the **OpenAI Agents SDK** (`openai-agents`) backed by a custom `ScriptedModel` / `ScriptedModelProvider` conforming to `agents.models.interface.Model` so automated tests run through the real `Agent` + `Runner.run()` loop with external SDK tracing disabled by default (`tracing_disabled=True`). Live OpenAI/Anthropic model execution is opt-in via environment configuration. Defer heavier graph frameworks (e.g., LangGraph) unless concrete cyclic multi-agent requirements exceed what Agents SDK + PostgreSQL state machines handle cleanly.

---

## ADR-003: Control Plane / Data Plane Topology & Hardened Docker Sandbox Isolation

- **Status:** Implemented (Gateway HTTP boundary Phase 1; Hardened Docker Sandbox & Egress Proxy Phase 4)
- **Context:** Mounting raw `/var/run/docker.sock` directly into a web control plane grants host-root equivalence, and per-call container cold starts introduce measurable overhead compared to in-process calls.
- **Decision:**
  - Use a local-first modular monolith for the Control Plane (`FastAPI + PostgreSQL 16 + OPA 1.4.2`) rather than premature microservices.
  - Enforce an authenticated HTTP boundary (`POST /api/v1/gateway/invoke`) between untrusted agent runtimes and Control Plane internals.
  - Execute untrusted/external tools inside hardened ephemeral containers (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--pids-limit`, non-root UID, CPU/RAM/timeout caps) mediated through a narrow Sandbox Executor boundary and an allowlisted post-DNS SSRF-hardened egress proxy.
  - Report policy evaluation latency, mediation overhead, and container isolation overhead separately in `BENCHMARK.md`.

---

## ADR-004: Persistence — PostgreSQL 16 + SQLAlchemy 2.x + Alembic; Single Authoritative Model

- **Status:** Implemented (Phases 1–2)
- **Context:** Maintaining separate disconnected permission tables and policy blobs invites split-brain authorization drift, and a single privileged DB role cannot enforce append-only audit logs.
- **Decision:**
  - Standardize on **PostgreSQL 16** (local Docker Compose default; hosted PostgreSQL supported via `DATABASE_URL`) with **SQLAlchemy 2.x (async)** and **Alembic** migrations.
  - Store immutable versioned Rego bundles in `policy_versions` with a PostgreSQL partial unique index (`uq_policy_versions_single_active`) guaranteeing at most one active policy version, projecting verified agent/tool metadata cleanly as OPA inputs.
  - Enforce **append-only `audit_logs`** via role separation (`agentshield_migrator` vs. restricted `agentshield_app` with `REVOKE UPDATE, DELETE`), a `BEFORE UPDATE OR DELETE` PostgreSQL immutability trigger, advisory-locked sequential SHA-256 hash chaining, and signed periodic checkpoints (`audit_checkpoints`).

---

## ADR-005: Identity & Auth — Peppered HMAC Agent Keys + OIDC/JWT Admin RBAC

- **Status:** Implemented (Phases 1 & 3)
- **Context:** Running password-hashing algorithms like `bcrypt` on every high-frequency agent tool invocation adds CPU latency and creates a DoS vector, while storing a single key column prevents zero-downtime rotation.
- **Decision:**
  - **Agents:** Store rotatable, expirable, revocable 256-bit API keys in `agent_keys`, verified in constant time via server-peppered HMAC-SHA256 (`hmac.compare_digest`), paired with `X-Agent-ID` mismatch rejection.
  - **Human Admins / Approvers:** Pluggable `AdminAuthProvider` supporting local password-hashed JWT issuance (for zero-dependency local dev/CI) and Auth0 OIDC (RS256 JWKS) for enterprise federation, enforcing four RBAC roles (`viewer`, `operator`, `approver`, `security_admin`).

---

## ADR-006: Frontend — Next.js App Router + TypeScript + Tailwind CSS + REST & SSE

- **Status:** Implemented (Phases 2, 5 & 6)
- **Decision:** Standardize on **Next.js (App Router) + React + strict TypeScript + Tailwind CSS** communicating with FastAPI via typed REST JSON APIs, non-buffering Server-Sent Events (SSE) (`/api/v1/stream/events`), and an allowlisted server-side Route Handler proxy (`/api/control-plane/[...path]`) backed by server-set `HttpOnly; SameSite=Lax` JWT session cookies (`/api/auth/login`, `/api/auth/logout`, `/api/auth/session`) so admin credentials never enter client bundles. Enforce strict CSP and HTTP security headers on both Next.js and FastAPI, and skip GraphQL to avoid unnecessary complexity and attack surface.

---

## ADR-007: Security-First Phase Sequencing — Identity & Default-Deny Foundation Early

- **Status:** Implemented (Phase 1)
- **Context:** Evaluating policies before establishing verified agent identities forces authorization rules to rely on spoofable self-asserted headers and introduces costly architectural rework.
- **Decision:** Establish verified agent identity (`agent_keys` HMAC), strict Pydantic + RFC 8785 canonicalization, pre-persistence redaction, append-only audit logging, and default-deny gateway mediation right in Phase 1 before layering OPA/Rego in Phase 2 and full auth/quota/taint hardening in Phase 3.

---

## ADR-008: Observability, Notifications, Redis, MCP & External Tracing Boundaries

- **Status:** MCP Pinning (Phase 4) & Notifications (Phase 5) Implemented; OTel Phase 7
- **Decision:**
  - **OpenTelemetry + Jaeger:** Instrument Control Plane and Sandbox paths with a mandatory span-attribute redaction processor; export to local Jaeger via OTLP.
  - **Notifications (Resend & Webhooks):** Dispatch HITL approval alerts via `NotificationDispatcher` (local mock default; Resend email and HMAC-SHA256-signed SSRF-guarded webhooks when configured). Approval emails link only to the authenticated UI — never execute state changes on `GET`.
  - **MCP SDK:** Treat external MCP servers as untrusted data-plane components with cryptographic tool-manifest SHA-256 pinning against rug-pull mutations.
  - **Redis & External SaaS Tracing:** Defer Redis until multi-worker profiling justifies it (use PostgreSQL-backed sliding-window counters first); keep external SaaS trace export disabled by default to uphold zero-exfiltration defaults.

---

## ADR-009: Reproducible Security Benchmarking — Synthetic Enterprise Suite + AgentDojo Adapter

- **Status:** Accepted (Target Phase 8)
- **Decision:** Build a local containerized **Synthetic Enterprise Suite** (Finance, HR, Email sink, Metadata mock, MCP server with planted fake canary secrets) strictly partitioned into `dev` and `held_out` scenario sets to prevent policy overfitting, paired with an **AgentDojo** evaluation adapter comparing 4 defense modes (Unprotected, Prompt-Only, Deterministic Policy, Layered AgentShield).
