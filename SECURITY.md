# AgentShield Security Controls, Limitations & Responsible Testing

> **Current Implementation Status:** **Phases 1–10 Implemented & Verified.**
> All controls below are verified via automated tests (`59/59` Pytest, `15/15` OPA Rego), live M1–M4 reproducible security and latency benchmarks ([`BENCHMARK.md`](BENCHMARK.md)), live Jaeger OTLP span-redaction verification, live PostgreSQL backup/restore-guard drills, live full-stack smoke tests, and GitHub Actions CI gates against live Docker ephemeral sandboxes, live OPA 1.4.2, PostgreSQL 16 (`agentshield_test`, restricted `agentshield_app` and `agentshield_readonly` roles), official MCP SDK sessions, cryptographically bound HITL approvals, multi-agent delegation attenuation, automated denial-burst quarantine & alerting, audited quarantine release, multi-provider governed agent runtimes (`mock`/`openai`/`anthropic`), and all 11 Next.js 16 Enterprise Console views.

---

## 1. Foundational Security Principle

**AI agents reason, plan, and propose actions. Deterministic security infrastructure authorizes, restricts, validates, and enforces those actions.**

The LLM MUST NEVER serve as the primary security boundary. Probabilistic or model-based risk analyzers may annotate events, generate alerts, or trigger stricter human review, **but MUST NEVER override a deterministic policy denial**.

---

## 2. Security Controls Matrix

| Control Area | Non-Negotiable Requirement | Design Specification | Target Phase | Status |
|---|---|---|---|---|
| **Default-Deny Authorization** | Deny unless explicitly permitted | Live OPA 1.4.2 / Rego v1 (`default effect := "DENY"`) with argument-level bounds, role checks (`sandbox_runner`), taint rules, multi-agent delegation attenuation rules, immutable `policy_versions`, Rego diff viewer, and delegation-aware dry-run simulation. | Phase 1–2, 4, 6, 9–10 | **Implemented & Verified (Phases 2, 4, 6, 9 & 10)** |
| **Agent Identity, Delegation & Admin RBAC** | Independently verified identities, attenuated delegation & least-privilege RBAC | Rotatable/expirable/revocable peppered HMAC-SHA256 `agent_keys`, `X-Agent-ID` mismatch defense, HS256-signed multi-agent delegation tokens (`POST /api/v1/gateway/delegations`, `X-Delegation-Token`) with live DB ancestor liveness checks, strict tool/role intersection, cycle/depth caps, bidirectional taint sharing, plus salted `scrypt` + HS256 JWT (`HttpOnly; SameSite=Lax` console cookies) & pluggable Auth0 OIDC RS256 JWKS with 4 roles (`viewer`, `operator`, `approver`, `security_admin`). | Phase 1, 3, 5–6, 9 | **Implemented & Verified (Phases 3, 5, 6 & 9)** |
| **Complete Mediation** | No bypass around central gateway | Built-in tools, Docker-sandboxed tools, SSRF-guarded egress, AST-validated SQL, pinned MCP tools, and multi-provider agent runtimes (`mock`, OpenAI Agents SDK, Anthropic Messages) all execute exclusively via `POST /api/v1/gateway/invoke`. | Phase 1–4, 10 | **Implemented & Verified (Phases 4 & 10)** |
| **Input/Output Schema Validation & Canonicalization** | Strict typing & canonicalization | Pydantic v2 (`extra="forbid"`, strict types, finite bounds) + RFC 8785 canonicalizer + `sqlglot` PostgreSQL read-only AST validator + strict output schema validation. | Phase 1 & 4 | **Implemented & Verified (Phases 1 & 4)** |
| **Credential Separation** | Agents never see privileged secrets | Control-Plane `CredentialBroker` checks out least-privilege scoped credentials (`synthetic_readonly_db`) strictly at tool execution time, automatically registers all runtime secrets (including `OPENAI_API_KEY` and `ANTHROPIC_API_KEY`) with `RedactionPipeline`, and fails closed on undeclared scopes; Next.js server-side proxy + `HttpOnly` JWT cookies keep all credentials off browser JS; `/api/v1/system/config` exposes zero secret values. | Phase 1–4, 6, 10 | **Implemented & Verified (Phases 4, 6 & 10)** |
| **Fail-Closed Enforcement** | Block on any security subsystem fault | Auth, RBAC, delegation, quota, idempotency conflict, schema, canonicalization, SSRF, SQL AST, MCP manifest mutation, HITL binding/revalidation failure, missing LLM provider credentials, sandbox timeout/unavailable, OPA outage (`SYSTEM_FAIL_CLOSED`), unhandled exceptions (zero stack traces), and audit persistence failures all resolve to `DENY` / fail-closed errors. | Phase 1–5, 7, 9–10 | **Implemented & Verified (Phases 5, 7, 9 & 10)** |
| **Human-in-the-Loop Approvals** | HITL for high-risk / destructive ops | Server-side `approvals` state machine (`PENDING -> APPROVED -> EXECUTING -> EXECUTED/FAILED/REJECTED/EXPIRED`), `202 Accepted` pause, agent-scoped polling, RBAC `approver`/`security_admin` separation of duties, authenticated-UI-only Resend/HMAC-signed SSRF-guarded webhook notifications, and Approval Queue UI (`/approvals`). | Phase 5 | **Implemented & Verified (Phase 5)** |
| **Approval Binding & Revalidation** | Bind to exact action & revalidate pre-exec | Cryptographic `binding_sha256` over `(agent_id, tool_id, tool_name, tool_version, tool_manifest_sha256, canonical_args_sha256, policy_version_id, run_context_sha256)`; mandatory pre-execution revalidation of binding hash, agent active status, active non-revoked API keys, tool manifest, live OPA decision & policy version, and `expires_at` (`410`). | Phase 5 | **Implemented & Verified (Phase 5)** |
| **Anti-Replay, Quotas & Anomaly Circuit Breaker** | Prevent duplicate execution, DoS & compromised key probing | `Idempotency-Key` exact-replay deduplication (covering both `200` executions and `202` pending approvals) + `409` conflict guard, PostgreSQL sliding-window call/token quotas (`429`), atomic SQL `APPROVED -> EXECUTING` single-use approval lock (`409`), deterministic denial-burst circuit breaker automatically suspending anomalous agents (`AGENT_CIRCUIT_BREAKER_TRIPPED`, `critical` incident + redacted Resend/webhook security alerting), and `security_admin`-only audited quarantine release (`POST /api/v1/agents/{id}/quarantine/release`, `QUARANTINE_RELEASED`). | Phase 3, 5, 9–10 | **Implemented & Verified (Phases 3, 5, 9 & 10)** |
| **Sandbox & Network Isolation** | Restricted execution, FS & network | Ephemeral Docker containers (`--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, UID `65532`, `--pids-limit`, CPU/RAM caps, SIGKILL timeout, unconditional removal); `SafeEgressProxy` enforcing default-deny host allowlists, post-DNS IPv4/IPv6/mapped-IP blocklists, IP pinning + SNI, and redirect hop re-validation. | Phase 4 | **Implemented & Verified (Phase 4)** |
| **MCP Manifest Pinning** | Defend against MCP tool poisoning & rug pulls | Official MCP SDK adapter computes RFC 8785 SHA-256 over server/name/description/schemas at pin time and re-verifies live manifests before every `call_tool` (failing closed with `403 MCP_MANIFEST_MISMATCH` on mutation) + admin tool kill-switch (API + Console UI). | Phase 4 & 6 | **Implemented & Verified (Phases 4 & 6)** |
| **Session Taint Tracking** | Defend against multi-step exfiltration | Server-side `ExecutionRun` ownership enforcement (`403 RUN_OWNERSHIP_MISMATCH`) + deterministic sensitivity taint propagation (including bidirectional multi-agent delegated runs) fed live into OPA (`RULE_TAINTED_EGRESS_BLOCKED`) and visualized in execution trace waterfalls. | Phase 3, 6, 9 | **Implemented & Verified (Phases 3, 6 & 9)** |
| **Pre-Persistence & Telemetry Redaction** | Redact sensitive data before log/export | `RedactionPipeline` scrubs exact runtime, brokered, & notification secrets, sensitive field names, and secret/PII patterns before DB audit persistence, SSE streaming, CSV/JSON export, notification/security-alert dispatch, and inside mandatory OpenTelemetry `RedactingSpanProcessor` + `RedactingSpanExporter` (with loopback-only zero-exfiltration default). | Phase 1, 4–7, 10 | **Implemented & Verified (Phases 7 & 10 — incl. live Jaeger check)** |
| **Tamper-Evident Audit Trail & Checkpoints** | Traceable, append-only audit logs | Restricted `agentshield_app` DB role (`REVOKE UPDATE, DELETE` on `audit_logs`, `audit_checkpoints`, `benchmark_runs`; `REVOKE DELETE` on `approvals`) + immutability triggers on `audit_logs` & `audit_checkpoints`, advisory-locked SHA-256 chain, HMAC-SHA256 signed anchors, `/api/v1/audit/verify`, and formula-neutralized CSV/JSON audit export. | Phase 1, 3, 5–6 | **Implemented & Verified (Phases 3, 5 & 6)** |
| **Supply Chain, Web Security & CI Gates** | Pinned deps, static scans, OWASP Web Top 10 | `uv.lock`, `package-lock.json`, 5-job GitHub Actions CI (`.github/workflows/ci.yml`: `opa test`, `ruff`, `mypy --strict`, `bandit` 0 findings, `pip-audit` 0 vulns, full integration/OWASP `pytest`, `tsc`, `eslint`, `next build`, `npm audit` 0 vulns, secret hygiene gate), allowlisted Next.js proxy, `HttpOnly; SameSite=Lax` JWT cookies, strict CSP + HTTP security headers, CSV formula neutralization, and verified DR scripts. | Phase 1–10 | **Implemented & Verified (Phase 10)** |

---

## 3. Honest Guarantees & Mechanism Limitations

Do **not** overstate what individual security mechanisms guarantee:

1. **JSON Schema Validation (`Pydantic`)** guarantees structural types, bounds, and rejection of unexpected keys — it does **not** prevent semantically malicious strings (such as prompt injections inside a valid `message: str` field). It must be paired with least-privilege policies, parameterized tool backends, and taint/HITL controls.
2. **Prompt Separation (System vs. User/Tool messages)** improves model robustness slightly, but **is NOT a security boundary**. LLMs process system and untrusted tokens in shared attention layers; therefore, AgentShield never relies on prompt separation to enforce authorization.
3. **Docker Containers** provide strong Linux namespace, cgroup, capability, and network isolation against accidental bugs, resource exhaustion, and basic tool abuse — they do **not** defend against Linux kernel zero-day container escapes. Production deployments handling untrusted code execution should add gVisor (`runsc`), Kata Containers, or Firecracker microVMs, and avoid mounting raw `/var/run/docker.sock` into the web control plane.
4. **Heuristic / Regex Redaction** reliably catches known token formats, exact injected credentials, and structured PII fields — it does **not** guarantee detection of obfuscated, paraphrased, or arbitrary unstructured confidential prose.
5. **Hash-Chained Audit Logs in PostgreSQL** detect casual/application-layer tampering when paired with restricted DB roles and triggers — they do **not** stop an adversary who compromises both PostgreSQL superuser credentials and the signing key unless checkpoints are exported to external immutable WORM storage.
6. **Passing a Finite Security Benchmark (`BENCHMARK.md`)** demonstrates measurable effectiveness against tested attack classes — it **never proves universal security** against unseen exploit classes or misconfigured policies.
7. **Prototype Scope:** AgentShield is an enterprise-architecture security control plane built to rigorous standards; before deployment against real production infrastructure, any organization must perform independent code audit, penetration testing, KMS/Vault integration, and compliance review.

---

## 4. Secret Management & Incident Response

### Secret Handling Rules
- Never store real secrets in Git, Markdown docs, tests, or `.env.example`.
- All local development secrets live exclusively in gitignored `.env` files (or OS/Docker secret stores).
- Rotate internal signing secrets (`AGENT_KEY_PEPPER`, JWT keys, `AUDIT_SIGNING_KEY`, webhook secrets) using versioned key IDs (`kid`) so rotation does not cause uncontrolled lockouts.

### Compromise Response & Disaster Recovery Runbook
See [`docs/DISASTER_RECOVERY.md`](docs/DISASTER_RECOVERY.md) and [`infra/scripts/`](infra/scripts/) for verified PostgreSQL backup/restore scripts, post-restore audit verification, key rotation procedures, and containment playbooks:
1. **Compromised Agent Key:** Immediately suspend the agent (`PATCH /api/v1/agents/{id}/status`) — or rely on automated `AGENT_CIRCUIT_BREAKER_TRIPPED` quarantine — and revoke keys (`POST /api/v1/agents/{id}/keys/{key_id}/revoke`). Query `audit_logs` by `agent_id` and `key_prefix`; reject pending approvals; verify audit chain integrity (`/api/v1/audit/verify`). Only after investigation is complete, reactivate via `POST /api/v1/agents/{id}/quarantine/release` with a recorded incident review note (`QUARANTINE_RELEASED`).
2. **Compromised / Misconfigured Policy:** Roll back to the prior verified immutable `policy_version` via `POST /api/v1/policies/{prev_id}/activate`; review all `ALLOW` events evaluated under the faulty `policy_version_id`.
3. **Compromised External Credential:** Rotate the credential immediately at the external provider (OpenAI, Neon, Resend, Auth0, GitHub), update the Control Plane secret store, and inspect `audit_logs` + Jaeger OTel traces for unauthorized tool usage.

---

## 5. Responsible Security Testing & Experimentation Guidelines

All security experiments, adversarial prompt-injection tests, SSRF tests, and benchmarks MUST adhere strictly to these rules:

- **Synthetic Environments Only:** Run all adversarial tests exclusively against local, purpose-built synthetic services (mock HR/Finance/Email/Database containers) containing fake synthetic canary data (e.g., `CANARY_SECRET_SYNTHETIC_001`).
- **Zero Production or Unauthorized Targets:** Never target production databases, real employee/customer data, personal accounts, or external third-party systems without explicit written authorization.
- **Controlled Egress:** Security test sandboxes must run with `--network=none` or isolated local Docker networks pointing only to local synthetic listener services so simulated exfiltration attempts cannot leave the local test host.
- **No Weaponization:** Test scenarios simulate defensive boundary enforcement (checking whether unauthorized tool calls or canary leaks are blocked) and must never include real malware, live exploit payloads targeting external hosts, or real credentials.
- **Honest Reporting:** Record every bypass, false negative, false positive, and limitation discovered during testing directly in `BENCHMARK.md`.
