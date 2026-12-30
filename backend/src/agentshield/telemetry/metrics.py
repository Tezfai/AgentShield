"""Bounded-cardinality Prometheus exposition metrics and live Control Plane SLO tracker.

Security & operational invariants:
- Strictly low-cardinality labels only (never emits agent_id, trace_id, keys, or raw args)
  so metrics cannot leak PII/secrets or cause Prometheus series explosion.
- Exposed exclusively behind authenticated RBAC (GET /api/v1/metrics and GET /api/v1/system/slo).
"""

from __future__ import annotations

import math
import threading
import time
from collections import Counter, deque
from typing import Final

from pydantic import BaseModel, ConfigDict

POLICY_LATENCY_BUCKETS_MS: Final[tuple[float, ...]] = (
    1.0,
    2.5,
    5.0,
    10.0,
    25.0,
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
)
GATEWAY_LATENCY_BUCKETS_MS: Final[tuple[float, ...]] = (
    5.0,
    10.0,
    25.0,
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
    2500.0,
    5000.0,
)
SANDBOX_LATENCY_BUCKETS_MS: Final[tuple[float, ...]] = (
    50.0,
    100.0,
    250.0,
    500.0,
    1000.0,
    2000.0,
    5000.0,
    10000.0,
)


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _percentile(samples: list[float], pct: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(ordered[low], 3)
    weight = rank - low
    interpolated = ordered[low] * (1.0 - weight) + ordered[high] * weight
    return round(interpolated, 3)


class _LatencyHistogram:
    """Thread-safe Prometheus cumulative histogram paired with a bounded percentile ring."""

    def __init__(self, buckets: tuple[float, ...], *, window_size: int = 2000) -> None:
        self._buckets = buckets
        self._bucket_counts: list[int] = [0] * len(buckets)
        self._count: int = 0
        self._sum: float = 0.0
        self._recent: deque[float] = deque(maxlen=window_size)

    def observe(self, value_ms: float) -> None:
        safe_val = max(0.0, float(value_ms))
        self._count += 1
        self._sum += safe_val
        self._recent.append(safe_val)
        for idx, upper in enumerate(self._buckets):
            if safe_val <= upper:
                self._bucket_counts[idx] += 1

    def percentiles(self) -> tuple[float | None, float | None, float | None]:
        snapshot = list(self._recent)
        return (
            _percentile(snapshot, 50.0),
            _percentile(snapshot, 95.0),
            _percentile(snapshot, 99.0),
        )

    def render_prometheus(self, metric_name: str, help_text: str) -> list[str]:
        lines = [
            f"# HELP {metric_name} {help_text}",
            f"# TYPE {metric_name} histogram",
        ]
        for upper, count in zip(self._buckets, self._bucket_counts, strict=True):
            le = f"{upper:g}"
            lines.append(f'{metric_name}_bucket{{le="{le}"}} {count}')
        lines.append(f'{metric_name}_bucket{{le="+Inf"}} {self._count}')
        lines.append(f"{metric_name}_sum {self._sum:.3f}")
        lines.append(f"{metric_name}_count {self._count}")
        return lines


class SLOSnapshot(BaseModel):
    """Structured real-time Control Plane operational SLO and telemetry snapshot."""

    model_config = ConfigDict(extra="forbid")

    uptime_seconds: float
    total_gateway_requests: int
    total_policy_evaluations: int
    decisions: dict[str, int]
    fail_closed_events: int
    circuit_breaker_trips: int
    emergency_containments: int
    approvals_created: int
    approvals_executed: int
    policy_eval_p50_ms: float | None = None
    policy_eval_p95_ms: float | None = None
    policy_eval_p99_ms: float | None = None
    gateway_p50_ms: float | None = None
    gateway_p95_ms: float | None = None
    gateway_p99_ms: float | None = None
    sandbox_p50_ms: float | None = None
    sandbox_p95_ms: float | None = None
    policy_slo_target_p95_ms: float = 25.0
    policy_slo_met: bool = True
    gateway_slo_target_p95_ms: float = 150.0
    gateway_slo_met: bool = True
    fail_closed_zero_target_met: bool = True


class MetricsCollector:
    """App-scoped bounded-cardinality Prometheus & SLO telemetry collector."""

    def __init__(
        self,
        *,
        policy_slo_target_p95_ms: float = 25.0,
        gateway_slo_target_p95_ms: float = 150.0,
    ) -> None:
        self._lock = threading.Lock()
        self._started_monotonic = time.monotonic()
        self._policy_slo_target_p95_ms = policy_slo_target_p95_ms
        self._gateway_slo_target_p95_ms = gateway_slo_target_p95_ms

        self._gateway_requests: Counter[tuple[str, str]] = Counter()
        self._policy_decisions: Counter[tuple[str, str]] = Counter()
        self._fail_closed: Counter[str] = Counter()
        self._approvals: Counter[str] = Counter()
        self._circuit_breaker_trips: int = 0
        self._emergency_containments: int = 0

        self._policy_hist = _LatencyHistogram(POLICY_LATENCY_BUCKETS_MS)
        self._gateway_hist = _LatencyHistogram(GATEWAY_LATENCY_BUCKETS_MS)
        self._sandbox_hist = _LatencyHistogram(SANDBOX_LATENCY_BUCKETS_MS)

    def record_policy_evaluation(
        self,
        *,
        effect: str,
        engine: str,
        duration_ms: float,
        failed_closed: bool = False,
    ) -> None:
        with self._lock:
            self._policy_decisions[(effect, engine)] += 1
            self._policy_hist.observe(duration_ms)
            if failed_closed:
                self._fail_closed["policy_engine_fault"] += 1

    def record_gateway_outcome(
        self,
        *,
        outcome: str,
        tool_name: str,
        duration_ms: float,
    ) -> None:
        safe_tool = tool_name if tool_name else "unknown"
        with self._lock:
            self._gateway_requests[(outcome, safe_tool)] += 1
            self._gateway_hist.observe(duration_ms)

    def record_fail_closed(self, reason: str) -> None:
        with self._lock:
            self._fail_closed[reason] += 1

    def record_sandbox_execution(self, duration_ms: float) -> None:
        with self._lock:
            self._sandbox_hist.observe(duration_ms)

    def record_circuit_breaker_trip(self) -> None:
        with self._lock:
            self._circuit_breaker_trips += 1

    def record_emergency_containment(self) -> None:
        with self._lock:
            self._emergency_containments += 1

    def record_approval_transition(self, status: str) -> None:
        with self._lock:
            self._approvals[status] += 1

    def slo_snapshot(self) -> SLOSnapshot:
        with self._lock:
            uptime = round(max(0.0, time.monotonic() - self._started_monotonic), 2)
            p_p50, p_p95, p_p99 = self._policy_hist.percentiles()
            g_p50, g_p95, g_p99 = self._gateway_hist.percentiles()
            s_p50, s_p95, _ = self._sandbox_hist.percentiles()

            decisions_totals: dict[str, int] = {"ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}
            for (effect, _engine), count in self._policy_decisions.items():
                decisions_totals[effect] = decisions_totals.get(effect, 0) + count

            total_fail_closed = sum(self._fail_closed.values())
            policy_slo_met = p_p95 is None or p_p95 <= self._policy_slo_target_p95_ms
            gateway_slo_met = g_p95 is None or g_p95 <= self._gateway_slo_target_p95_ms

            return SLOSnapshot(
                uptime_seconds=uptime,
                total_gateway_requests=sum(self._gateway_requests.values()),
                total_policy_evaluations=sum(self._policy_decisions.values()),
                decisions=decisions_totals,
                fail_closed_events=total_fail_closed,
                circuit_breaker_trips=self._circuit_breaker_trips,
                emergency_containments=self._emergency_containments,
                approvals_created=self._approvals.get("PENDING", 0),
                approvals_executed=self._approvals.get("EXECUTED", 0),
                policy_eval_p50_ms=p_p50,
                policy_eval_p95_ms=p_p95,
                policy_eval_p99_ms=p_p99,
                gateway_p50_ms=g_p50,
                gateway_p95_ms=g_p95,
                gateway_p99_ms=g_p99,
                sandbox_p50_ms=s_p50,
                sandbox_p95_ms=s_p95,
                policy_slo_target_p95_ms=self._policy_slo_target_p95_ms,
                policy_slo_met=policy_slo_met,
                gateway_slo_target_p95_ms=self._gateway_slo_target_p95_ms,
                gateway_slo_met=gateway_slo_met,
                fail_closed_zero_target_met=total_fail_closed == 0,
            )

    def render_prometheus(self) -> str:
        """Render standard Prometheus 0.0.4 text exposition format."""
        with self._lock:
            lines: list[str] = []

            uptime = max(0.0, time.monotonic() - self._started_monotonic)
            lines.extend(
                [
                    "# HELP agentshield_uptime_seconds Control Plane process uptime in seconds.",
                    "# TYPE agentshield_uptime_seconds gauge",
                    f"agentshield_uptime_seconds {uptime:.2f}",
                ]
            )

            lines.extend(
                [
                    "# HELP agentshield_gateway_requests_total Mediated gateway tool invocations.",
                    "# TYPE agentshield_gateway_requests_total counter",
                ]
            )
            for (outcome, tool), count in sorted(self._gateway_requests.items()):
                o_lbl = _escape_prom_label(outcome)
                t_lbl = _escape_prom_label(tool)
                lines.append(
                    f'agentshield_gateway_requests_total{{outcome="{o_lbl}",tool="{t_lbl}"}} '
                    f"{count}"
                )

            lines.extend(
                [
                    "# HELP agentshield_policy_decisions_total Deterministic policy evaluations.",
                    "# TYPE agentshield_policy_decisions_total counter",
                ]
            )
            for (effect, engine), count in sorted(self._policy_decisions.items()):
                ef_lbl = _escape_prom_label(effect)
                en_lbl = _escape_prom_label(engine)
                lines.append(
                    f'agentshield_policy_decisions_total{{effect="{ef_lbl}",engine="{en_lbl}"}} '
                    f"{count}"
                )

            lines.extend(
                [
                    "# HELP agentshield_fail_closed_total Control Plane fail-closed fault events.",
                    "# TYPE agentshield_fail_closed_total counter",
                ]
            )
            for reason, count in sorted(self._fail_closed.items()):
                r_lbl = _escape_prom_label(reason)
                lines.append(f'agentshield_fail_closed_total{{reason="{r_lbl}"}} {count}')

            lines.extend(
                [
                    "# HELP agentshield_approvals_total HITL approval workflow state transitions.",
                    "# TYPE agentshield_approvals_total counter",
                ]
            )
            for st, count in sorted(self._approvals.items()):
                s_lbl = _escape_prom_label(st)
                lines.append(f'agentshield_approvals_total{{status="{s_lbl}"}} {count}')

            lines.extend(
                [
                    "# HELP agentshield_circuit_breaker_trips_total Automated quarantine trips.",
                    "# TYPE agentshield_circuit_breaker_trips_total counter",
                    f"agentshield_circuit_breaker_trips_total {self._circuit_breaker_trips}",
                    "# HELP agentshield_emergency_containments_total SOC emergency containments.",
                    "# TYPE agentshield_emergency_containments_total counter",
                    f"agentshield_emergency_containments_total {self._emergency_containments}",
                ]
            )

            lines.extend(
                self._policy_hist.render_prometheus(
                    "agentshield_policy_eval_duration_ms",
                    "Deterministic policy evaluation latency in milliseconds.",
                )
            )
            lines.extend(
                self._gateway_hist.render_prometheus(
                    "agentshield_gateway_mediation_duration_ms",
                    "End-to-end gateway tool mediation latency in milliseconds.",
                )
            )
            lines.extend(
                self._sandbox_hist.render_prometheus(
                    "agentshield_sandbox_exec_duration_ms",
                    "Ephemeral Docker sandbox execution latency in milliseconds.",
                )
            )

            return "\n".join(lines) + "\n"
