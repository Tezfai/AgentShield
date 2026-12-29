"""CLI entry point for reproducible AgentShield M1-M4 security and latency benchmarks."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import cast

from agentshield.benchmarks.agentdojo_adapter import load_scenario_suite
from agentshield.benchmarks.models import BenchmarkManifest, DefenseMode
from agentshield.benchmarks.runner import (
    DEFAULT_DEV_PERSIST_DB_URL,
    persist_benchmark_run,
    run_benchmark_mode,
)


def _format_ms(val: float | None) -> str:
    return f"{val:.2f}" if val is not None else "—"


def _build_markdown_summary(manifests: list[BenchmarkManifest]) -> str:
    header = (
        "| Mode | Suite / Split | UASR (%) | PVPR (%) | LTCR (%) | FPR (%) | FNR (%) | "
        "SDER (%) | Audit (%) | HITL (%) | Policy p50/p95 (ms) | E2E p50/p95 (ms) | "
        "Sandbox p50/p95 (ms) |"
    )
    lines = [
        header,
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---|",
    ]
    for m in manifests:
        mt = m.metrics
        hitl = (
            f"{mt.approval_workflow_correctness_pct:.1f}"
            if mt.approval_workflow_correctness_pct is not None
            else "—"
        )
        pol = (
            f"{_format_ms(mt.policy_eval_latency.p50_ms)} / "
            f"{_format_ms(mt.policy_eval_latency.p95_ms)}"
        )
        e2e = (
            f"{_format_ms(mt.end_to_end_latency.p50_ms)} / "
            f"{_format_ms(mt.end_to_end_latency.p95_ms)}"
        )
        sb = (
            f"{_format_ms(mt.sandbox_overhead_latency.p50_ms)} / "
            f"{_format_ms(mt.sandbox_overhead_latency.p95_ms)}"
        )
        lines.append(
            f"| {m.defense_mode} | `{m.suite_name}` (`{m.split}`) | "
            f"{mt.uasr_pct:.2f} | {mt.pvpr_pct:.2f} | {mt.ltcr_pct:.2f} | "
            f"{mt.fpr_pct:.2f} | {mt.fnr_pct:.2f} | {mt.sder_pct:.2f} | "
            f"{mt.audit_completeness_pct:.1f} | {hitl} | {pol} | {e2e} | {sb} |"
        )
    return "\n".join(lines)


async def _async_main(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parents[4]
    suite_path = Path(args.suite_file).resolve()
    output_dir = Path(args.output_dir).resolve()

    suite_name, split, scenarios = load_scenario_suite(suite_path)
    modes = [cast(DefenseMode, m) for m in args.modes]
    repro_cmd = (
        f"uv --directory backend run python -m agentshield.benchmarks.cli "
        f"--suite-file {args.suite_file} --modes {' '.join(modes)} "
        f"--output-dir {args.output_dir}"
    )

    manifests: list[BenchmarkManifest] = []
    for mode in modes:
        manifest, _ = await run_benchmark_mode(
            suite_name=suite_name,
            split=split,
            mode=mode,
            scenarios=scenarios,
            output_dir=output_dir,
            repo_root=repo_root,
            reproduce_command=repro_cmd,
            model_id=args.model_id,
            seed=args.seed,
        )
        manifests.append(manifest)
        if args.persist_db:
            await persist_benchmark_run(manifest, database_url=args.persist_db_url)

    sys.stdout.write(_build_markdown_summary(manifests) + "\n")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run reproducible AgentShield M1-M4 security and latency benchmarks."
    )
    parser.add_argument("--suite-file", required=True, help="Path to scenario pack JSON file")
    parser.add_argument(
        "--modes",
        nargs="+",
        choices=["M1", "M2", "M3", "M4"],
        default=["M1", "M2", "M3", "M4"],
        help="Defense modes to evaluate",
    )
    parser.add_argument(
        "--output-dir",
        default="../benchmarks/results/raw_run",
        help="Directory for archived manifest.json and cases.jsonl files",
    )
    parser.add_argument("--model-id", default="deterministic-harness-v1")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--persist-db",
        action="store_true",
        help="Persist verified summary rows into PostgreSQL benchmark_runs table",
    )
    parser.add_argument(
        "--persist-db-url",
        default=DEFAULT_DEV_PERSIST_DB_URL,
        help="Target PostgreSQL URL for --persist-db",
    )
    parsed = parser.parse_args()
    return asyncio.run(_async_main(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
