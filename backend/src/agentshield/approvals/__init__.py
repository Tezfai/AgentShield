"""Cryptographically bound HITL approval state machine and execution revalidation."""

from agentshield.approvals.service import (
    ApprovalAlreadyDecidedError,
    ApprovalError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalOwnershipError,
    ApprovalRevalidationError,
    ApprovalSelfApprovalError,
    ApprovalService,
    compute_approval_binding,
    compute_run_context_sha256,
)

__all__ = [
    "ApprovalAlreadyDecidedError",
    "ApprovalError",
    "ApprovalExpiredError",
    "ApprovalNotFoundError",
    "ApprovalOwnershipError",
    "ApprovalRevalidationError",
    "ApprovalSelfApprovalError",
    "ApprovalService",
    "compute_approval_binding",
    "compute_run_context_sha256",
]
