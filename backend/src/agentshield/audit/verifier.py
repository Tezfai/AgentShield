"""Offline, zero-database cryptographic verifier for exported AgentShield audit proof bundles.

Security purpose (T-13):
- Allows external compliance auditors or WORM-archive pipelines to independently verify
  the entire SHA-256 hash chain, sequential continuity, bundle digest, and HMAC-SHA256
  checkpoint signatures completely offline without connecting to PostgreSQL or the Control Plane.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentshield.audit.service import (
    GENESIS_HASH,
    compute_audit_entry_hash,
    compute_checkpoint_signature,
)
from agentshield.gateway.canonicalizer import canonical_sha256


class AuditProofEntry(BaseModel):
    """Single pre-redacted audit ledger record inside an exported proof bundle."""

    model_config = ConfigDict(extra="forbid")

    seq_id: int = Field(ge=1)
    id: uuid.UUID
    timestamp: datetime
    trace_id: str
    event_type: str
    agent_id: uuid.UUID | None = None
    actor_id: str | None = None
    tool_name: str | None = None
    decision: str
    policy_version_id: str | None = None
    matched_rule_ids: list[str] = Field(default_factory=list)
    redacted_payload: dict[str, Any] = Field(default_factory=dict)
    outcome: str
    prev_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    entry_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class AuditProofCheckpoint(BaseModel):
    """Signed periodic chain anchor exported alongside audit entries."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    through_seq_id: int = Field(ge=1)
    chain_head_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    key_id: str
    signature_hmac: str = Field(pattern=r"^[0-9a-f]{64}$")
    created_by: str
    created_at: datetime


class AuditProofBundle(BaseModel):
    """Self-contained, WORM-ready cryptographic audit proof bundle."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "agentshield.audit_proof.v1"
    exported_at: datetime
    entries_count: int = Field(ge=0)
    checkpoints_count: int = Field(ge=0)
    head_seq_id: int | None = None
    head_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    bundle_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    entries: list[AuditProofEntry]
    checkpoints: list[AuditProofCheckpoint]


class OfflineVerificationReport(BaseModel):
    """Deterministic outcome of offline cryptographic proof bundle verification."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    bundle_digest_valid: bool
    chain_valid: bool
    checkpoints_valid: bool
    signatures_checked: bool
    entries_checked: int
    checkpoints_checked: int
    head_seq_id: int | None
    head_hash: str
    first_broken_seq_id: int | None = None
    reason: str | None = None


def compute_proof_bundle_sha256(
    *,
    entries: list[dict[str, Any]],
    checkpoints: list[dict[str, Any]],
) -> str:
    """Compute deterministic RFC 8785 SHA-256 digest over proof bundle entries and checkpoints."""
    return canonical_sha256(
        {"entries": entries, "checkpoints": checkpoints},
        max_depth=32,
        max_payload_bytes=32 * 1024 * 1024,
    )


def verify_audit_proof_bundle(
    raw_bundle: AuditProofBundle | dict[str, Any],
    *,
    signing_key: str | None = None,
) -> OfflineVerificationReport:
    """Independently verify hash chain, bundle digest, and signed checkpoints offline."""
    bundle = (
        raw_bundle
        if isinstance(raw_bundle, AuditProofBundle)
        else AuditProofBundle.model_validate(raw_bundle)
    )

    serialized_entries = [e.model_dump(mode="json") for e in bundle.entries]
    serialized_checkpoints = [c.model_dump(mode="json") for c in bundle.checkpoints]
    recomputed_bundle_digest = compute_proof_bundle_sha256(
        entries=serialized_entries,
        checkpoints=serialized_checkpoints,
    )
    bundle_digest_valid = hmac.compare_digest(recomputed_bundle_digest, bundle.bundle_sha256)
    if not bundle_digest_valid:
        return OfflineVerificationReport(
            valid=False,
            bundle_digest_valid=False,
            chain_valid=False,
            checkpoints_valid=False,
            signatures_checked=signing_key is not None,
            entries_checked=len(bundle.entries),
            checkpoints_checked=len(bundle.checkpoints),
            head_seq_id=bundle.head_seq_id,
            head_hash=bundle.head_hash,
            reason="bundle_sha256 digest mismatch (bundle payload was altered)",
        )

    expected_prev = GENESIS_HASH
    prev_seq_id: int | None = None
    hash_by_seq: dict[int, str] = {}

    for entry in bundle.entries:
        if prev_seq_id is not None and entry.seq_id <= prev_seq_id:
            return OfflineVerificationReport(
                valid=False,
                bundle_digest_valid=True,
                chain_valid=False,
                checkpoints_valid=False,
                signatures_checked=signing_key is not None,
                entries_checked=len(bundle.entries),
                checkpoints_checked=0,
                head_seq_id=prev_seq_id,
                head_hash=expected_prev,
                first_broken_seq_id=entry.seq_id,
                reason="non-monotonic seq_id ordering detected",
            )
        if not hmac.compare_digest(entry.prev_hash, expected_prev):
            return OfflineVerificationReport(
                valid=False,
                bundle_digest_valid=True,
                chain_valid=False,
                checkpoints_valid=False,
                signatures_checked=signing_key is not None,
                entries_checked=len(bundle.entries),
                checkpoints_checked=0,
                head_seq_id=prev_seq_id,
                head_hash=expected_prev,
                first_broken_seq_id=entry.seq_id,
                reason="prev_hash linkage mismatch",
            )
        recomputed = compute_audit_entry_hash(
            prev_hash=entry.prev_hash,
            entry_id=entry.id,
            timestamp=entry.timestamp,
            trace_id=entry.trace_id,
            event_type=entry.event_type,
            agent_id=entry.agent_id,
            actor_id=entry.actor_id,
            tool_name=entry.tool_name,
            decision=entry.decision,
            policy_version_id=entry.policy_version_id,
            matched_rule_ids=list(entry.matched_rule_ids),
            redacted_payload=dict(entry.redacted_payload),
            outcome=entry.outcome,
        )
        if not hmac.compare_digest(recomputed, entry.entry_hash):
            return OfflineVerificationReport(
                valid=False,
                bundle_digest_valid=True,
                chain_valid=False,
                checkpoints_valid=False,
                signatures_checked=signing_key is not None,
                entries_checked=len(bundle.entries),
                checkpoints_checked=0,
                head_seq_id=entry.seq_id,
                head_hash=expected_prev,
                first_broken_seq_id=entry.seq_id,
                reason="entry_hash content digest mismatch",
            )
        expected_prev = entry.entry_hash
        prev_seq_id = entry.seq_id
        hash_by_seq[entry.seq_id] = entry.entry_hash

    if bundle.head_seq_id != prev_seq_id or not hmac.compare_digest(
        bundle.head_hash, expected_prev
    ):
        return OfflineVerificationReport(
            valid=False,
            bundle_digest_valid=True,
            chain_valid=False,
            checkpoints_valid=False,
            signatures_checked=signing_key is not None,
            entries_checked=len(bundle.entries),
            checkpoints_checked=0,
            head_seq_id=prev_seq_id,
            head_hash=expected_prev,
            reason="bundle head_seq_id or head_hash does not match computed chain head",
        )

    checkpoints_valid = True
    broken_reason: str | None = None
    for cp in bundle.checkpoints:
        recorded_hash = hash_by_seq.get(cp.through_seq_id)
        if recorded_hash is None or not hmac.compare_digest(recorded_hash, cp.chain_head_hash):
            checkpoints_valid = False
            broken_reason = f"checkpoint seq #{cp.through_seq_id} does not match audit entries"
            break
        if signing_key is not None:
            expected_sig = compute_checkpoint_signature(
                signing_key=signing_key,
                key_id=cp.key_id,
                through_seq_id=cp.through_seq_id,
                chain_head_hash=cp.chain_head_hash,
            )
            if not hmac.compare_digest(expected_sig, cp.signature_hmac):
                checkpoints_valid = False
                broken_reason = f"checkpoint seq #{cp.through_seq_id} HMAC signature invalid"
                break

    return OfflineVerificationReport(
        valid=checkpoints_valid,
        bundle_digest_valid=True,
        chain_valid=True,
        checkpoints_valid=checkpoints_valid,
        signatures_checked=signing_key is not None,
        entries_checked=len(bundle.entries),
        checkpoints_checked=len(bundle.checkpoints),
        head_seq_id=prev_seq_id,
        head_hash=expected_prev,
        reason=broken_reason,
    )


def _cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify an exported AgentShield audit proof bundle offline."
    )
    parser.add_argument("bundle_path", type=Path, help="Path to exported JSON proof bundle")
    parser.add_argument(
        "--signing-key-env",
        default="AUDIT_SIGNING_KEY",
        help="Environment variable holding optional AUDIT_SIGNING_KEY for HMAC verification",
    )
    args = parser.parse_args(argv)
    raw = json.loads(args.bundle_path.read_text(encoding="utf-8"))
    key = os.environ.get(args.signing_key_env) or None
    report = verify_audit_proof_bundle(raw, signing_key=key)
    sys.stdout.write(report.model_dump_json(indent=2) + "\n")
    return 0 if report.valid else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(_cli_main())
