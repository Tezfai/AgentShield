"""HITL approval notification dispatcher supporting mock, Resend email, and signed webhooks.

Security invariants (T-14):
- Approval notifications link strictly to the authenticated Approval Queue UI page
  (`{APPROVAL_UI_BASE_URL}?approval_id=<uuid>`). One-click GET approval tokens are NEVER
  generated or embedded in emails/webhooks so corporate link scanners cannot auto-approve.
- Payloads are defensively scrubbed through RedactionPipeline before leaving the Control Plane.
- Outbound webhooks execute exclusively through SSRF-hardened SafeEgressProxy with explicit
  WEBHOOK_ALLOWED_HOSTS allowlisting and HMAC-SHA256 signatures
  (`X-AgentShield-Signature-256: sha256=<hex>` over `<timestamp>.<body>`).
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import httpx

from agentshield.config.settings import Settings
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.sandbox.egress_proxy import SafeEgressProxy, SSRFBlockedError


@dataclass(frozen=True, slots=True)
class ApprovalNotificationEvent:
    """Pre-redacted notification payload for a pending HITL approval request."""

    event_type: str
    approval_id: str
    trace_id: str
    agent_name: str
    tool_name: str
    tool_version: str
    risk_tier: str
    matched_rule_ids: list[str]
    binding_sha256: str
    expires_at: datetime
    review_url: str
    canonical_args_redacted: dict[str, Any]

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "approval_id": self.approval_id,
            "trace_id": self.trace_id,
            "agent_name": self.agent_name,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "risk_tier": self.risk_tier,
            "matched_rule_ids": list(self.matched_rule_ids),
            "binding_sha256": self.binding_sha256,
            "expires_at": self.expires_at.isoformat(),
            "review_url": self.review_url,
            "canonical_args_redacted": dict(self.canonical_args_redacted),
        }


@dataclass(frozen=True, slots=True)
class SecurityAlertEvent:
    """Pre-redacted high-severity security alert (e.g., automated circuit-breaker quarantine)."""

    event_type: str
    severity: str
    trace_id: str
    agent_id: str
    agent_name: str
    matched_rule_ids: list[str]
    summary: str
    details: dict[str, Any]
    triggered_at: datetime
    incidents_url: str

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "severity": self.severity,
            "trace_id": self.trace_id,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "matched_rule_ids": list(self.matched_rule_ids),
            "summary": self.summary,
            "details": dict(self.details),
            "triggered_at": self.triggered_at.isoformat(),
            "incidents_url": self.incidents_url,
        }


@dataclass(frozen=True, slots=True)
class NotificationDeliveryResult:
    """Outcome of dispatching a notification to a single channel."""

    channel: str
    delivered: bool
    detail: str
    status_code: int | None = None


def compute_webhook_signature(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Compute HMAC-SHA256 webhook signature header value (`sha256=<hex>`)."""
    signed_payload = f"{timestamp}.".encode("ascii") + raw_body
    digest = hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(
    *,
    secret: str,
    timestamp: int,
    raw_body: bytes,
    signature_header: str,
) -> bool:
    """Verify an AgentShield webhook HMAC-SHA256 signature in constant time."""
    expected = compute_webhook_signature(secret, timestamp, raw_body)
    return hmac.compare_digest(expected, signature_header.strip())


class NotificationDispatcher:
    """Dispatches redacted HITL approval & security alerts via mock, Resend, and signed webhooks."""

    def __init__(
        self,
        settings: Settings,
        *,
        redactor: RedactionPipeline,
        webhook_egress_proxy: SafeEgressProxy | None = None,
        resend_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._redactor = redactor
        self._webhook_proxy = webhook_egress_proxy or SafeEgressProxy(
            settings,
            allowed_hosts=settings.webhook_allowed_hosts_list,
        )
        self._resend_transport = resend_transport
        self._mock_history: deque[dict[str, Any]] = deque(maxlen=200)

    @property
    def sent_mock_events(self) -> list[dict[str, Any]]:
        """Inspectable ring buffer of mock-mode dispatches (used in local dev/CI tests)."""
        return list(self._mock_history)

    def build_review_url(self, approval_id: str) -> str:
        """Build authenticated UI review link (never embeds one-click approval tokens)."""
        base = self._settings.approval_ui_base_url.rstrip("/")
        return f"{base}?approval_id={approval_id}"

    def build_incidents_url(self) -> str:
        """Build authenticated UI incidents review URL derived from APPROVAL_UI_BASE_URL."""
        base = self._settings.approval_ui_base_url.rstrip("/")
        if base.endswith("/approvals"):
            return f"{base[:-10]}/incidents"
        return f"{base}/incidents"

    async def dispatch(self, event: ApprovalNotificationEvent) -> list[NotificationDeliveryResult]:
        """Dispatch a pre-redacted approval notification according to NOTIFICATION_MODE."""
        raw_payload = event.to_json_dict()
        redacted_payload = self._redactor.redact_value(raw_payload)
        safe_dict: dict[str, Any] = (
            redacted_payload if isinstance(redacted_payload, dict) else {"event": redacted_payload}
        )

        mode = self._settings.notification_mode
        results: list[NotificationDeliveryResult] = []

        if mode == "mock":
            self._mock_history.append(safe_dict)
            results.append(
                NotificationDeliveryResult(
                    channel="mock",
                    delivered=True,
                    detail="Recorded in local mock notification queue",
                    status_code=200,
                )
            )
            return results

        if mode in {"resend", "multi"}:
            results.append(await self._send_resend_email(event, safe_dict))

        if mode in {"webhook", "multi"}:
            results.append(await self._send_signed_webhook(safe_dict))

        return results

    async def dispatch_security_alert(
        self,
        event: SecurityAlertEvent,
    ) -> list[NotificationDeliveryResult]:
        """Dispatch a redacted high-severity security alert across configured channels."""
        raw_payload = event.to_json_dict()
        redacted_payload = self._redactor.redact_value(raw_payload)
        safe_dict: dict[str, Any] = (
            redacted_payload if isinstance(redacted_payload, dict) else {"event": redacted_payload}
        )

        mode = self._settings.notification_mode
        results: list[NotificationDeliveryResult] = []

        if mode == "mock":
            self._mock_history.append(safe_dict)
            results.append(
                NotificationDeliveryResult(
                    channel="mock",
                    delivered=True,
                    detail="Recorded security alert in local mock notification queue",
                    status_code=200,
                )
            )
            return results

        if mode in {"resend", "multi"}:
            results.append(await self._send_resend_security_alert(event, safe_dict))

        if mode in {"webhook", "multi"}:
            results.append(await self._send_signed_webhook(safe_dict))

        return results

    async def _send_resend_security_alert(
        self,
        event: SecurityAlertEvent,
        safe_payload: dict[str, Any],
    ) -> NotificationDeliveryResult:
        api_key_obj = self._settings.resend_api_key
        recipients = self._settings.resend_approver_emails_list
        if api_key_obj is None or not api_key_obj.get_secret_value().strip():
            return NotificationDeliveryResult(
                channel="resend",
                delivered=False,
                detail="RESEND_API_KEY not configured",
            )
        api_key = api_key_obj.get_secret_value().strip()
        if api_key.startswith("re_REPLACE") or not recipients:
            return NotificationDeliveryResult(
                channel="resend",
                delivered=False,
                detail="Resend alerting is not configured with live recipients/key",
            )

        escaped_details = html.escape(
            json.dumps(safe_payload.get("details", {}), indent=2, sort_keys=True)
        )
        html_body = (
            f"<h2>AgentShield Security Alert ({html.escape(event.severity.upper())})</h2>"
            f"<p><strong>Event:</strong> {html.escape(event.event_type)}<br>"
            f"<strong>Agent:</strong> {html.escape(event.agent_name)} "
            f"(<code>{html.escape(event.agent_id)}</code>)<br>"
            f"<strong>Rules:</strong> {html.escape(', '.join(event.matched_rule_ids))}<br>"
            f"<strong>Summary:</strong> {html.escape(event.summary)}</p>"
            f"<pre>{escaped_details}</pre>"
            f'<p><a href="{html.escape(event.incidents_url, quote=True)}">'
            "Review Security Incidents in AgentShield Console</a></p>"
        )
        body = {
            "from": self._settings.resend_from_email,
            "to": recipients,
            "subject": (
                f"[AgentShield {event.severity.upper()}] "
                f"{event.event_type}: {event.agent_name}"
            ),
            "html": html_body,
        }
        try:
            async with httpx.AsyncClient(
                transport=self._resend_transport,
                timeout=httpx.Timeout(5.0),
            ) as client:
                resp = await client.post(
                    "https://api.resend.com/emails",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                    },
                    json=body,
                )
            ok = 200 <= resp.status_code < 300
            detail_msg = (
                "Security alert sent via Resend API"
                if ok
                else f"Resend HTTP {resp.status_code}"
            )
            return NotificationDeliveryResult(
                channel="resend",
                delivered=ok,
                detail=detail_msg,
                status_code=resp.status_code,
            )
        except httpx.HTTPError as exc:
            return NotificationDeliveryResult(
                channel="resend",
                delivered=False,
                detail=f"Resend network error ({type(exc).__name__})",
            )

    async def _send_resend_email(
        self,
        event: ApprovalNotificationEvent,
        safe_payload: dict[str, Any],
    ) -> NotificationDeliveryResult:
        api_key_obj = self._settings.resend_api_key
        recipients = self._settings.resend_approver_emails_list
        if api_key_obj is None or not api_key_obj.get_secret_value().strip():
            return NotificationDeliveryResult(
                channel="resend",
                delivered=False,
                detail="RESEND_API_KEY not configured",
            )
        api_key = api_key_obj.get_secret_value().strip()
        if api_key.startswith("re_REPLACE"):
            return NotificationDeliveryResult(
                channel="resend",
                delivered=False,
                detail="RESEND_API_KEY still uses placeholder value",
            )
        if not recipients:
            return NotificationDeliveryResult(
                channel="resend",
                delivered=False,
                detail="RESEND_APPROVER_EMAILS is empty",
            )

        escaped_agent = html.escape(event.agent_name)
        escaped_tool = html.escape(f"{event.tool_name} v{event.tool_version}")
        escaped_rules = html.escape(", ".join(event.matched_rule_ids))
        escaped_binding = html.escape(event.binding_sha256[:16])
        escaped_url = html.escape(event.review_url, quote=True)
        escaped_args = html.escape(
            json.dumps(safe_payload.get("canonical_args_redacted", {}), indent=2, sort_keys=True)
        )

        html_body = (
            "<h2>AgentShield Human Approval Required</h2>"
            f"<p><strong>Agent:</strong> {escaped_agent}<br>"
            f"<strong>Tool:</strong> {escaped_tool} ({html.escape(event.risk_tier)})<br>"
            f"<strong>Rules:</strong> {escaped_rules}<br>"
            f"<strong>Binding SHA-256:</strong> <code>{escaped_binding}...</code><br>"
            f"<strong>Expires At:</strong> {html.escape(event.expires_at.isoformat())}</p>"
            f"<pre>{escaped_args}</pre>"
            f'<p><a href="{escaped_url}">Open Authenticated Approval Queue</a></p>'
            "<p><small>Review and submit Approve/Reject via authenticated POST inside "
            "AgentShield Console. No action is taken by following this link.</small></p>"
        )

        body = {
            "from": self._settings.resend_from_email,
            "to": recipients,
            "subject": f"[AgentShield Approval Required] {event.agent_name} -> {event.tool_name}",
            "html": html_body,
        }

        try:
            async with httpx.AsyncClient(
                transport=self._resend_transport,
                timeout=httpx.Timeout(5.0),
            ) as client:
                resp = await client.post(
                    "https://api.resend.com/emails",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                    },
                    json=body,
                )
            ok = 200 <= resp.status_code < 300
            return NotificationDeliveryResult(
                channel="resend",
                delivered=ok,
                detail="Sent via Resend API" if ok else f"Resend HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        except httpx.HTTPError as exc:
            return NotificationDeliveryResult(
                channel="resend",
                delivered=False,
                detail=f"Resend network error ({type(exc).__name__})",
            )

    async def _send_signed_webhook(
        self,
        safe_payload: dict[str, Any],
    ) -> NotificationDeliveryResult:
        target_url = (self._settings.webhook_url or "").strip()
        if not target_url:
            return NotificationDeliveryResult(
                channel="webhook",
                delivered=False,
                detail="WEBHOOK_URL is not configured",
            )

        timestamp = int(time.time())
        raw_body = json.dumps(safe_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = compute_webhook_signature(
            self._settings.webhook_signing_secret.get_secret_value(),
            timestamp,
            raw_body,
        )

        try:
            resp = await self._webhook_proxy.post_json(
                target_url,
                body_bytes=raw_body,
                headers={
                    "X-AgentShield-Timestamp": str(timestamp),
                    "X-AgentShield-Signature-256": signature,
                    "X-AgentShield-Event": str(safe_payload.get("event_type", "APPROVAL_PENDING")),
                },
            )
            ok = 200 <= resp.status_code < 300
            return NotificationDeliveryResult(
                channel="webhook",
                delivered=ok,
                detail="Signed webhook delivered" if ok else f"Webhook HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        except SSRFBlockedError as exc:
            return NotificationDeliveryResult(
                channel="webhook",
                delivered=False,
                detail=f"SSRF blocked ({exc.reason_code}): {exc.message}",
            )
        except httpx.HTTPError as exc:
            return NotificationDeliveryResult(
                channel="webhook",
                delivered=False,
                detail=f"Webhook transport error ({type(exc).__name__})",
            )
