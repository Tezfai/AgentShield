# AgentShield Disaster Recovery & Security Incident Runbook

This runbook defines repeatable operational procedures for backing up, restoring, verifying, and containing security incidents across a self-hosted AgentShield Control Plane deployment (PostgreSQL 16, OPA 1.4.2, Jaeger, FastAPI Control Plane, and Next.js Enterprise Console).

---

## 1. Recovery Objectives & Persistence Boundaries

| Component | Statefulness | Authoritative Source of Truth | Recovery Strategy |
|---|---|---|---|
| **PostgreSQL 16** | Stateful | Primary DB (`agentshield`) | Encrypted/checksummed `pg_dump` backups + external WORM export of `audit_checkpoints` |
| **OPA 1.4.2 (`agentshield-opa`)** | Ephemeral | `policy_versions` table (`status='active'`) | Control Plane automatically compiles & pushes active Rego bundle on startup |
| **FastAPI Control Plane & Next.js Console** | Stateless | Container images + secret store (`.env` / Vault / KMS) | Redeploy containers from pinned Git commit + inject secrets |
| **Python Tool Sandbox (`agentshield-python-sandbox:local`)** | Ephemeral | `sandboxes/python-runner/Dockerfile` | Rebuild immutable image; zero persistent container state |
| **Jaeger (`agentshield-jaeger`)** | Ephemeral telemetry | OTLP redacted spans (non-authoritative) | Restart container; authoritative compliance trail lives in PostgreSQL `audit_logs` |

---

## 2. Scheduled Backup Procedure

### Prerequisites
- Anchor the current audit ledger head before backup by creating a signed checkpoint:
  ```bash
  curl -sf -X POST http://127.0.0.1:8000/api/v1/audit/checkpoints \
    -H "Authorization: Bearer <SECURITY_ADMIN_JWT>"
  ```
- Export the self-contained cryptographic proof bundle (all pre-redacted `audit_logs`, `audit_checkpoints`, and RFC 8785 `bundle_sha256`) to independent append-only/WORM storage (e.g., S3 Object Lock or offline archive):
  ```bash
  curl -sf http://127.0.0.1:8000/api/v1/audit/proof-bundle \
    -H "Authorization: Bearer <VIEWER_OR_ADMIN_JWT>" \
    -o ./backups/audit-proof-bundle.json
  AUDIT_SIGNING_KEY="<KEY>" uv --directory backend run python -m agentshield.audit.verifier \
    ../backups/audit-proof-bundle.json
  ```

### Running the Backup Script
```bash
chmod +x infra/scripts/backup_postgres.sh infra/scripts/restore_postgres.sh
./infra/scripts/backup_postgres.sh ./backups agentshield
```

The backup script:
1. Executes `pg_dump --format=custom --compress=6` against `agentshield-postgres`.
2. Sets `0600` file permissions on the archive and sidecar checksum file.
3. Validates archive readability immediately via `pg_restore --list`.
4. Writes a `sha256sum` verification manifest (`<archive>.sha256`).

> **Security Note:** Never commit `./backups/` to Git (protected by `.gitignore`). Encrypt archives at rest with KMS/age/GPG before uploading to off-host storage.

---

## 3. Full Restore Drill & Post-Restore Integrity Verification

### Step 1: Recreate Infrastructure & Roles
```bash
docker compose -f infra/docker-compose.yml up -d postgres opa jaeger
docker build -t agentshield-python-sandbox:local sandboxes/python-runner
```
Ensure `infra/postgres/init/01_roles.sql` has initialized the three least-privilege roles:
- `agentshield_migrator` (table owner, migrations only)
- `agentshield_app` (restricted runtime: NO `UPDATE`/`DELETE` on `audit_logs`, `audit_checkpoints`, `benchmark_runs`; NO `DELETE` on `approvals`)
- `agentshield_readonly` (`SELECT` strictly on `synthetic_finance_records`)

### Step 2: Restore Verified Dump
To test into an isolated staging database (`agentshield_test`) or recover `agentshield`:
```bash
./infra/scripts/restore_postgres.sh ./backups/agentshield-<TIMESTAMP>.dump agentshield --confirm-target agentshield
```

### Step 3: Verify Schema Version, OPA Sync & Cryptographic Audit Chain
1. Confirm Alembic head:
   ```bash
   uv --directory backend run alembic current
   ```
2. Start the FastAPI Control Plane (`uvicorn agentshield.api.app:app`) — startup lifespan automatically syncs the active immutable bundle from `policy_versions` into OPA 1.4.2.
3. Verify `/api/v1/health` reports `status="ok"`, `database="ok"`, and `opa="ok"`.
4. **Mandatory Cryptographic Audit Verification:**
   ```bash
   curl -sf http://127.0.0.1:8000/api/v1/audit/verify \
     -H "Authorization: Bearer <VIEWER_OR_ADMIN_JWT>"
   ```
   Confirm `valid == true`, `checkpoints_valid == true`, and compare `head_hash` against your externally archived `audit_checkpoints` / WORM proof bundle.

---

## 4. Cryptographic Key Rotation Procedures

1. **Agent API Keys (Zero-Downtime):**
   - Use `POST /api/v1/agents/{agent_id}/keys/rotate` (or the **Rotate Key** button on `/agents`) with `revoke_existing: false`.
   - Deploy the new one-time API key to the agent runtime.
   - Revoke the old key immediately via `POST /api/v1/agents/{agent_id}/keys/{old_key_id}/revoke`.
2. **Audit Checkpoint Signing Key (`AUDIT_SIGNING_KEY`):**
   - Generate a new 32+ byte random key (`python3 -c "import secrets; print(secrets.token_hex(32))"`).
   - Increment `CRYPTO_KEY_ID` (e.g., `v1` -> `v2`) and retain prior key material in your external verification keyring so historical checkpoints remain verifiable.
3. **Admin JWT Signing Secret (`JWT_SIGNING_SECRET`) / Auth0 OIDC:**
   - Rotating `JWT_SIGNING_SECRET` immediately invalidates all active local admin sessions (operators re-authenticate via `/login`).
   - In Auth0 OIDC mode (`ADMIN_AUTH_MODE=auth0`), JWKS rotation is handled automatically via Auth0's `/.well-known/jwks.json` cache.
4. **Webhook Signing Secret (`WEBHOOK_SIGNING_SECRET`):**
   - Update receiver validation secret first or support dual-secret validation window, then update `WEBHOOK_SIGNING_SECRET` and restart Control Plane.

---

## 5. Security Incident Containment Playbooks

### Playbook A: Compromised Agent API Key
1. **Immediate Atomic Containment:** Execute `POST /api/v1/agents/{id}/contain` with an incident justification (or click **Contain** directly on `/incidents` or `/agents`). In a single PostgreSQL transaction, this suspends the agent (immediately invalidating active multi-agent delegations), revokes all active API keys, auto-rejects all `PENDING`/`APPROVED` HITL requests, logs `AGENT_EMERGENCY_CONTAINED`, and dispatches a critical security alert.
2. **Forensics & Recovery:** Filter `/audit` and `/incidents` by `agent_id` and `key_prefix`; export an offline-verifiable proof bundle (`/api/v1/audit/proof-bundle`) and inspect correlated Jaeger spans by `agentshield.trace_id`. Once remediated, narrow permissions via `PATCH /api/v1/agents/{id}/permissions`, issue a new key, and release quarantine via `POST /api/v1/agents/{id}/quarantine/release`.

### Playbook B: Misconfigured or Overly Permissive Policy Activated
1. **Immediate Rollback:** On `/policies` (or `POST /api/v1/policies/{prior_version_id}/activate`), atomically reactivate the last known-good immutable `policy_version`.
2. **Blast-Radius Audit:** Query `audit_logs` for every `TOOL_ALLOWED` event evaluated under the faulty `policy_version_id`. Note that any `PENDING` approvals created under the old policy version automatically fail pre-execution revalidation (`RULE_APPROVAL_POLICY_VERSION_DRIFT`).

### Playbook C: Suspected Audit Log Tampering
1. Run `GET /api/v1/audit/verify` and record `first_broken_seq_id` and `reason`, and run offline verification (`python -m agentshield.audit.verifier`) against externally archived WORM proof bundles.
2. Compare PostgreSQL `audit_checkpoints` against externally archived WORM checkpoint signatures.
3. Revoke database superuser credentials, rotate `AUDIT_SIGNING_KEY` + `AGENT_KEY_PEPPER` + `JWT_SIGNING_SECRET`, preserve forensic disk/DB snapshots, and restore from the last verified clean backup.

### Playbook D: Compromised External Provider Credential
1. Revoke the leaked credential immediately at the external provider (OpenAI, Anthropic, Resend, Auth0, Neon, GitHub).
2. Issue a replacement credential with minimum required scopes, update `.env` / secret manager, and restart Control Plane so `RedactionPipeline` registers the new secret for exact-match scrubbing.
3. Audit `audit_logs` and Jaeger traces for any anomalous tool invocations during the exposure window.
