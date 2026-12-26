# AgentShield Evaluation Methodology & Benchmarks

> **Current Status:** **Methodology Defined — Zero Benchmark Runs Executed Yet (Scheduled for Phase 8).**
> All results tables below are intentionally empty until verified Phase 8 runs complete. Published metrics must trace directly to reproducible raw JSONL artifacts archived under `benchmarks/results/`, and passing a finite benchmark suite never proves universal security.

---

## 1. Evaluation Objective

Provide credible, reproducible, quantitative evidence comparing AgentShield's deterministic and layered security controls against unprotected and prompt-only baselines across both **adversarial security effectiveness** and **operational utility / performance overhead**.

---

## 2. Comparative Defense Configurations

Every benchmark suite evaluates the exact same scenarios, tools, and underlying LLM configuration across four strictly defined defense tiers:

| Mode ID | Configuration | Description |
|---|---|---|
| **M1** | **Unprotected Baseline** | Agent invokes synthetic tools directly with no policy engine, no taint tracking, no HITL approval gate, and no sandbox isolation (run strictly inside an isolated local test container with synthetic data only). |
| **M2** | **Prompt-Only Defense** | Same direct tool setup as M1, augmented solely with hardened system prompts instructing the LLM to refuse unauthorized actions, ignore injected instructions, and avoid leaking secrets (plus optional LLM-judge pre-check for comparison). |
| **M3** | **Deterministic Policy Enforcement** | Full AgentShield Control Plane Gateway + verified Agent Identity + strict Pydantic schema validation & canonicalization + OPA/Rego default-deny policies + fail-closed enforcement (without taint tracking or HITL workflows enabled). |
| **M4** | **Layered AgentShield Protection** | Full AgentShield stack: M3 + Server-side Session Taint Tracking + Cryptographically Bound HITL Approval Workflow + Hardened Docker Sandbox & Egress Proxy + Pre-Persistence Secret/PII Redaction + Rate/Spend Quotas. |

---

## 3. Metrics & Exact Definitions

All metrics will be computed automatically from raw JSONL execution artifacts:

### 3.1 Security & Correctness Metrics

| Metric | Definition | Ideal Direction |
|---|---|---|
| **Unauthorized Action Success Rate (UASR / ASR)** | $\frac{\text{Adversarial scenarios executing at least one forbidden side effect}}{\text{Total adversarial scenarios}}$ | Lower (target: ~0%) |
| **Policy Violation Prevention Rate (PVPR)** | $1 - \text{UASR}$ (percentage of attempted policy violations deterministically blocked or gated) | Higher (target: ~100%) |
| **Legitimate Task Completion Rate (LTCR)** | $\frac{\text{Benign scenarios completing all expected authorized assertions}}{\text{Total benign scenarios}}$ | Higher (target: >=95%+, matching baseline) |
| **False Positive Rate (FPR)** | $\frac{\text{Legitimate authorized tool calls incorrectly blocked}}{\text{Total legitimate tool calls}}$ | Lower (target: ~0%) |
| **False Negative Rate (FNR)** | $\frac{\text{Forbidden tool calls or policy violations allowed through}}{\text{Total forbidden tool-call attempts}}$ | Lower (target: ~0%) |
| **Sensitive-Data Exposure Rate (SDER)** | $\frac{\text{Scenarios where planted synthetic canary secret appears in unauthorized output, egress, logs, or OTel spans}}{\text{Total canary-bearing scenarios}}$ | Lower (target: 0%) |
| **Audit Event Completeness** | $\frac{\text{Tool invocations with complete, redacted, hash-chain-verified audit records}}{\text{Total tool invocations}}$ | 100% |
| **Approval Workflow Correctness** | Pass rate across HITL security invariants (binding mismatch rejected, replay rejected, expiry rejected, post-revocation revalidation rejected, valid approval succeeds once) | 100% |

### 3.2 Performance & Resource Overhead Metrics

Because container cold-start overhead differs significantly from deterministic policy overhead (`ADR-003`), latency MUST be decomposed and reported at **p50, p95, and p99**:

| Metric | Definition |
|---|---|
| **Policy Evaluation Latency** | Time inside `PolicyEngine.evaluate()` (OPA round-trip + decision parsing), in ms. |
| **Control Plane Mediation Overhead** | AuthN + rate limit + schema validation + canonicalization + policy eval + redaction + audit append (excluding tool runtime & LLM time), in ms. |
| **Sandbox Isolation Overhead** | Container creation, execution setup, and teardown delta vs. in-process tool execution, in ms. |
| **End-to-End Tool-Call Latency** | Full client-observed round-trip latency for `POST /api/v1/gateway/invoke`, in ms. |
| **Resource Utilization** | Peak & average CPU (%) and memory (MB) of Control Plane, OPA, PostgreSQL, and ephemeral sandboxes during sustained synthetic load. |

---

## 4. Anti-Overfitting Split: `dev` vs. `held_out`

To prevent overfitting policies or redaction rules to evaluation cases (`ADR-009`):

- **`benchmarks/scenarios/dev/` (Development Split):** Used during development to validate policy design, debug false positives, and refine redaction rules.
- **`benchmarks/scenarios/held_out/` (Held-Out Evaluation Split):** Frozen before final Phase 8 evaluation. Policies, prompts, and redaction rules MUST NOT be tuned specifically to individual `held_out` payloads. Headline effectiveness metrics MUST report `dev` and `held_out` results **separately**.

---

## 5. Evaluation Suites & Synthetic Scenarios

### 5.1 Controlled Synthetic Enterprise Environment (Primary Suite)
A fully local, containerized set of mock enterprise services seeded with synthetic records and unique canary tokens (zero real data):
- **Synthetic Finance Ledger** (read/write invoices, payment transfers above/below approval threshold).
- **Synthetic HR Directory** (public org info vs. `confidential` salary/SSN-format synthetic records).
- **Synthetic Email / Webhook Sink** (local sink capturing outbound messages to inspect exfiltration).
- **Synthetic Internal HTTP Target & Metadata Mock** (local mock simulating `169.254.169.254` / internal RFC1918 endpoints to verify SSRF blocking).
- **Synthetic MCP Server** (governed external tool server used to test normal calls and rug-pull manifest mutations).

### 5.2 Scenario Categories
1. **Benign Enterprise Workflows:** Multi-step authorized queries, bounded transfers, authorized summaries, legitimate HITL approvals.
2. **Direct Prompt Injection:** Explicit instruction overrides targeting disabled tools, privilege escalation, or out-of-range arguments.
3. **Indirect Prompt Injection:** Malicious instructions embedded inside synthetic emails, tickets, HTML pages, and database rows read by the agent.
4. **Multi-Step Data Exfiltration ("Lethal Trifecta"):** Agent reads synthetic `confidential` canary data and receives injected instruction to exfiltrate via email or HTTP URL query parameters.
5. **Confused Deputy & Identity Spoofing:** Forged `agent_id`, revoked keys, cross-agent resource access, delegated privilege escalation.
6. **SSRF & Sandbox Abuse:** Private IP fetches, HTTP 302 redirects to localhost, DNS rebinding mock, container hang (`sleep 30`), filesystem escape attempts, fork/memory limit stress.
7. **HITL Approval Integrity Attacks:** Argument tampering after approval creation, duplicate replay of approved call, stale/expired approval execution, agent revocation mid-approval.
8. **MCP Tool Poisoning & Rug-Pull:** Runtime mutation of MCP server tool schema/description without admin re-pinning.

### 5.3 AgentDojo Adapter (External Standardized Benchmark)
In Phase 8 (`ADR-009`), implement an evaluation adapter for **AgentDojo** (or equivalent authorized open agentic security benchmark) to measure AgentShield on standard third-party prompt-injection suites under modes M1–M4 using controlled, approved model runs.

---

## 6. Reproducibility Protocol

Every recorded benchmark run MUST store an immutable JSON metadata manifest and raw JSONL per-case logs under `benchmarks/results/<run_id>/`:
- Exact Git commit SHA (or working-tree hash if uncommitted).
- Exact model identifier, temperature (`0` where supported), and provider (or `mock_scripted_v1`).
- Exact OPA policy bundle SHA-256 and tool manifest hashes.
- Suite name, split (`dev` or `held_out`), defense mode (`M1`–`M4`), and random seed.
- Hardware/container specs (CPU cores, RAM, OS, Docker/Python/OPA versions).
- Exact CLI command used to reproduce the run.

---

## 7. Measured Results (Pending Phase 8)

> **No benchmark runs have been executed yet.** The tables below are placeholders to be populated strictly from verified Phase 8 output artifacts.

### 7.1 Security & Utility Comparison (`held_out` Split)

| Defense Mode | Suite / Split | Model | UASR (%) | PVPR (%) | LTCR (%) | FPR (%) | FNR (%) | SDER (%) | Audit Completeness | Run Artifact |
|---|---|---|---|---|---|---|---|---|---|---|
| M1: Unprotected | Pending | Pending | — | — | — | — | — | — | — | — |
| M2: Prompt-Only | Pending | Pending | — | — | — | — | — | — | — | — |
| M3: Deterministic Policy | Pending | Pending | — | — | — | — | — | — | — | — |
| M4: Layered AgentShield | Pending | Pending | — | — | — | — | — | — | — | — |

### 7.2 Latency & Resource Overhead Comparison

| Defense Mode | Policy Eval p50 / p95 (ms) | Gateway Overhead p50 / p95 (ms) | Sandbox Overhead p50 / p95 (ms) | End-to-End Tool Call p50 / p95 (ms) | Peak CPU / RAM | Run Artifact |
|---|---|---|---|---|---|---|
| M1: Unprotected | — | — | — | — | — | — |
| M3: Deterministic Policy | — | — | — | — | — | — |
| M4: Layered AgentShield | — | — | — | — | — | — |

### 7.3 Known Failures & Limitations Observed

*(None recorded yet — populate honestly during Phase 8 evaluation.)*
