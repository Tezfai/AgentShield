"""Notification dispatcher for HITL approval workflows (mock, Resend email, signed webhooks)."""

from agentshield.notifications.dispatcher import (
    ApprovalNotificationEvent,
    NotificationDeliveryResult,
    NotificationDispatcher,
    compute_webhook_signature,
    verify_webhook_signature,
)

__all__ = [
    "ApprovalNotificationEvent",
    "NotificationDeliveryResult",
    "NotificationDispatcher",
    "compute_webhook_signature",
    "verify_webhook_signature",
]
