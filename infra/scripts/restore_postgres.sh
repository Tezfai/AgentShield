#!/usr/bin/env bash
# AgentShield PostgreSQL restore utility with SHA-256 verification and explicit target confirmation.
# Usage: ./infra/scripts/restore_postgres.sh <dump_file> <target_db> --confirm-target <target_db>

set -euo pipefail

if [[ $# -ne 4 || "$3" != "--confirm-target" || "$2" != "$4" ]]; then
  echo "Usage: $0 <dump_file> <target_db> --confirm-target <target_db>" >&2
  exit 2
fi

DUMP_FILE="$1"
TARGET_DB="$2"
CONTAINER_NAME="${POSTGRES_CONTAINER:-agentshield-postgres}"
PG_USER="${POSTGRES_SUPERUSER:-postgres}"
CHECKSUM_FILE="${DUMP_FILE}.sha256"

if [[ ! -f "${DUMP_FILE}" ]]; then
  echo "ERROR: Dump file not found: ${DUMP_FILE}" >&2
  exit 1
fi

if [[ -f "${CHECKSUM_FILE}" ]]; then
  echo "[AgentShield Restore] Verifying SHA-256 checksum..."
  sha256sum -c "${CHECKSUM_FILE}"
else
  echo "WARNING: Checksum sidecar ${CHECKSUM_FILE} not found; proceeding only after archive list check."
fi

echo "[AgentShield Restore] Validating archive structure..."
docker exec -i "${CONTAINER_NAME}" pg_restore --list < "${DUMP_FILE}" >/dev/null

echo "[AgentShield Restore] Restoring into '${TARGET_DB}' on '${CONTAINER_NAME}'..."
docker exec -i "${CONTAINER_NAME}" \
  pg_restore -U "${PG_USER}" -d "${TARGET_DB}" --clean --if-exists --single-transaction \
  < "${DUMP_FILE}"

echo "[AgentShield Restore] Verifying append-only role restrictions on audit tables..."
docker exec "${CONTAINER_NAME}" psql -U "${PG_USER}" -d "${TARGET_DB}" -c "\dp audit_logs" -c "\dp audit_checkpoints" -c "\dp approvals" -c "\dp benchmark_runs"

echo "[AgentShield Restore] COMPLETE. Next required step: run GET /api/v1/audit/verify to confirm hash-chain and signed checkpoint integrity."
