"""App-scoped OpenTelemetry TracerProvider manager with mandatory span redaction."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import NoOpTracerProvider, Span, SpanKind, Tracer
from opentelemetry.trace.status import Status, StatusCode

from agentshield import __version__
from agentshield.config.settings import Settings
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.telemetry.redacting_processor import (
    RedactingSpanExporter,
    RedactingSpanProcessor,
)


def _normalize_otlp_traces_endpoint(raw_endpoint: str) -> str:
    cleaned = raw_endpoint.strip().rstrip("/")
    if cleaned.endswith("/v1/traces"):
        return cleaned
    return f"{cleaned}/v1/traces"


class TelemetryManager:
    """Owns an isolated OpenTelemetry TracerProvider wired through RedactingSpanProcessor."""

    def __init__(
        self,
        *,
        settings: Settings,
        redactor: RedactionPipeline,
    ) -> None:
        self._settings = settings
        self._redactor = redactor
        self._mode = settings.otel_exporter_mode
        self._memory_exporter: InMemorySpanExporter | None = None
        self._sdk_provider: TracerProvider | None = None
        self._provider: trace.TracerProvider

        if self._mode == "disabled":
            self._provider = NoOpTracerProvider()
            return

        resource = Resource.create(
            {
                "service.name": settings.otel_service_name,
                "service.version": __version__,
                "deployment.environment": settings.app_env,
            }
        )
        sdk_provider = TracerProvider(resource=resource)

        if self._mode == "memory":
            memory_exporter = InMemorySpanExporter()
            safe_exporter = RedactingSpanExporter(memory_exporter, redactor)
            processor = RedactingSpanProcessor(
                SimpleSpanProcessor(safe_exporter),
                redactor,
            )
            sdk_provider.add_span_processor(processor)
            self._memory_exporter = memory_exporter
        elif self._mode == "otlp_http":
            endpoint = _normalize_otlp_traces_endpoint(settings.otel_exporter_otlp_endpoint)
            otlp_exporter = OTLPSpanExporter(
                endpoint=endpoint,
                timeout=float(settings.otel_export_timeout_seconds),
            )
            safe_exporter = RedactingSpanExporter(otlp_exporter, redactor)
            processor = RedactingSpanProcessor(
                BatchSpanProcessor(safe_exporter),
                redactor,
            )
            sdk_provider.add_span_processor(processor)

        self._sdk_provider = sdk_provider
        self._provider = sdk_provider

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def redaction_enforced(self) -> bool:
        return True

    @property
    def otlp_endpoint(self) -> str:
        return _normalize_otlp_traces_endpoint(self._settings.otel_exporter_otlp_endpoint)

    def get_tracer(self, name: str = "agentshield") -> Tracer:
        return self._provider.get_tracer(name, __version__)

    @contextmanager
    def start_span(
        self,
        name: str,
        *,
        tracer_name: str = "agentshield",
        kind: SpanKind = SpanKind.INTERNAL,
        attributes: Mapping[str, Any] | None = None,
    ) -> Iterator[Span]:
        """Start an instrumented span with safe attribute coercion and exception recording."""
        tracer = self.get_tracer(tracer_name)
        with tracer.start_as_current_span(name, kind=kind) as span:
            if attributes:
                for key, value in attributes.items():
                    if value is None:
                        continue
                    if isinstance(value, str | bool | int | float):
                        span.set_attribute(key, value)
                    elif isinstance(value, list | tuple):
                        span.set_attribute(key, [str(v) for v in value])
                    else:
                        span.set_attribute(key, str(value))
            try:
                yield span
            except Exception as exc:
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, str(exc)))
                raise

    def finished_spans(self) -> list[ReadableSpan]:
        """Return finished redacted spans when running in memory exporter mode."""
        if self._memory_exporter is None:
            return []
        return list(self._memory_exporter.get_finished_spans())

    def clear_spans(self) -> None:
        if self._memory_exporter is not None:
            self._memory_exporter.clear()

    def force_flush(self, timeout_millis: int = 5000) -> bool:
        if self._sdk_provider is None:
            return True
        return self._sdk_provider.force_flush(timeout_millis=timeout_millis)

    def shutdown(self) -> None:
        if self._sdk_provider is not None:
            self._sdk_provider.force_flush(timeout_millis=3000)
            self._sdk_provider.shutdown()
