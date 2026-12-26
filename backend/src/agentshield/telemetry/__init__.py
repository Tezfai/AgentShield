"""OpenTelemetry distributed tracing with mandatory pre-export span redaction."""

from agentshield.telemetry.redacting_processor import (
    RedactingSpanExporter,
    RedactingSpanProcessor,
    sanitize_readable_span,
)
from agentshield.telemetry.tracing import TelemetryManager

__all__ = [
    "RedactingSpanExporter",
    "RedactingSpanProcessor",
    "TelemetryManager",
    "sanitize_readable_span",
]
