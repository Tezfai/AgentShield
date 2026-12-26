"""Mandatory OpenTelemetry Span Redaction Processor and Exporter.

Strips registered runtime secrets, sensitive attribute keys (e.g., auth headers,
cookies, passwords, API keys), secret/PII value patterns, and secret-bearing
exception messages from every OpenTelemetry span BEFORE buffering or export.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from opentelemetry.context import Context
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, Span, SpanProcessor
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.trace.status import Status

from agentshield.redaction.redactor import SENSITIVE_KEY_TOKENS, RedactionPipeline

EXTRA_SENSITIVE_OTEL_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "x_admin_token",
        "x_agent_key",
        "url_query",
        "http_request_header_authorization",
        "http_request_header_cookie",
        "http_request_header_x_admin_token",
        "http_response_header_set_cookie",
        "db_statement",
        "db_connection_string",
    }
)


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _is_sensitive_otel_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_").replace(".", "_")
    if normalized in EXTRA_SENSITIVE_OTEL_KEY_TOKENS:
        return True
    parts = [part for part in normalized.split("_") if part]
    if any(part in SENSITIVE_KEY_TOKENS for part in parts):
        return True
    return any(token in normalized for token in SENSITIVE_KEY_TOKENS)


def _redact_attribute_value(
    key: str,
    value: Any,
    redactor: RedactionPipeline,
) -> Any:
    if _is_sensitive_otel_key(key):
        return f"[REDACTED:SENSITIVE_OTEL_ATTR:sha256={_short_hash(str(value))}]"

    if isinstance(value, str):
        return redactor.redact_string(value)

    if isinstance(value, bytes):
        decoded = value.decode("utf-8", errors="replace")
        return redactor.redact_string(decoded)

    if isinstance(value, bool | int | float) or value is None:
        return value

    if isinstance(value, Sequence) and not isinstance(value, str | bytes):
        sanitized_items: list[Any] = []
        for item in value:
            if isinstance(item, str):
                sanitized_items.append(redactor.redact_string(item))
            elif isinstance(item, bool | int | float):
                sanitized_items.append(item)
            else:
                sanitized_items.append(redactor.redact_string(str(item)))
        return tuple(sanitized_items)

    if isinstance(value, Mapping):
        return {
            str(k): _redact_attribute_value(str(k), v, redactor)
            for k, v in value.items()
        }

    return redactor.redact_string(str(value))


def _redact_attributes(
    attributes: Mapping[str, Any] | None,
    redactor: RedactionPipeline,
) -> dict[str, Any]:
    if not attributes:
        return {}
    return {
        str(k): _redact_attribute_value(str(k), v, redactor)
        for k, v in attributes.items()
    }


def sanitize_readable_span(
    span: ReadableSpan,
    redactor: RedactionPipeline,
) -> ReadableSpan:
    """Return a clean copy of a ReadableSpan with all secrets and sensitive keys scrubbed."""
    sanitized_name = redactor.redact_string(span.name)
    sanitized_attrs = _redact_attributes(span.attributes, redactor)

    sanitized_events: list[Event] = []
    for event in span.events:
        sanitized_events.append(
            Event(
                name=redactor.redact_string(event.name),
                attributes=_redact_attributes(event.attributes, redactor),
                timestamp=event.timestamp,
            )
        )

    status_desc = span.status.description
    sanitized_status = Status(
        status_code=span.status.status_code,
        description=redactor.redact_string(status_desc) if status_desc else None,
    )

    sanitized_resource: Resource | None = None
    if span.resource is not None:
        sanitized_resource = Resource.create(
            _redact_attributes(span.resource.attributes, redactor)
        )

    return ReadableSpan(
        name=sanitized_name,
        context=span.context,
        parent=span.parent,
        resource=sanitized_resource,
        attributes=sanitized_attrs,
        events=tuple(sanitized_events),
        links=span.links,
        kind=span.kind,
        status=sanitized_status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class RedactingSpanProcessor(SpanProcessor):
    """SpanProcessor that redacts every finished span before delegating to the inner processor."""

    def __init__(
        self,
        delegate: SpanProcessor,
        redactor: RedactionPipeline,
    ) -> None:
        self._delegate = delegate
        self._redactor = redactor

    def on_start(
        self,
        span: Span,
        parent_context: Context | None = None,
    ) -> None:
        self._delegate.on_start(span, parent_context=parent_context)

    def on_end(self, span: ReadableSpan) -> None:
        sanitized = sanitize_readable_span(span, self._redactor)
        self._delegate.on_end(sanitized)

    def shutdown(self) -> None:
        self._delegate.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._delegate.force_flush(timeout_millis=timeout_millis)


class RedactingSpanExporter(SpanExporter):
    """Defense-in-depth SpanExporter ensuring no unredacted span ever crosses an export boundary."""

    def __init__(
        self,
        delegate: SpanExporter,
        redactor: RedactionPipeline,
    ) -> None:
        self._delegate = delegate
        self._redactor = redactor

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        sanitized_batch = [sanitize_readable_span(span, self._redactor) for span in spans]
        return self._delegate.export(sanitized_batch)

    def shutdown(self) -> None:
        self._delegate.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._delegate.force_flush(timeout_millis=timeout_millis)
