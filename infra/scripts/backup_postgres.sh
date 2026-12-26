#!/usr/bin/env bash
# AgentShield PostgreSQL logical backup utility with SHA-256 checksum & archive verification.
# Usage: ./infra/scripts/backup_postgres.sh [output_dir] [database_name]

set -euo pipefail

OUTPUT_DIR="${1:-./backups}"
DB_NAME="${2:-agentshield}"
CONTAINER_NAME="${POSTGRES_CONTAINER:-agentshield-postgres}"
PG_USER="${POSTGRES_SUPERUSER:-postgres}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

mkdir -p "${OUTPUT_DIR}"
chmod 700 "${OUTPUT_DIR}"

DUMP_FILE="${OUTPUT_DIR}/${DB_NAME}-${TIMESTAMP}.dump"
CHECKSUM_FILE="${DUMP_FILE}.sha256"

echo "[AgentShield Backup] Dumping database '${DB_NAME}' from container '${CONTAINER_NAME}'..."
docker exec "${CONTAINER_NAME}" \
  pg_dump -U "${PG_USER}" -d "${DB_NAME}" --format=custom --compress=6 \
  > "${DUMP_FILE}"

chmod 600 "${DUMP_FILE}"

echo "[AgentShield Backup] Verifying archive readability via pg_restore --list..."
docker exec -i "${CONTAINER_NAME}" pg_restore --list < "${DUMP_FILE}" >/dev/null

sha256sum "${DUMP_FILE}" > "${CHECKSUM_FILE}"
chmod 600 "${CHECKSUM_FILE}"

echo "[AgentShield Backup] SUCCESS"
echo "  Archive : ${DUMP_FILE}"
echo "  Checksum: $(cat "${CHECKSUM_FILE}")"
