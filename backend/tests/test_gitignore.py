"""Verify repository .gitignore exclusions and ensure no ignored files are tracked."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _git_bin() -> str:
    git_path = shutil.which("git")
    assert git_path is not None, "git executable must be available on PATH"
    return git_path


def test_repository_exclusions() -> None:
    """Private notes, secrets, backups, and local artifacts are ignored; public files stay open."""
    private = {
        "ARCHITECTURE_GUIDE.md",
        "TECH_STACK.md",
        "PROJECT_INITIALIZATION.md",
        "AGENTS.md",
        "JOURNAL.md",
        "ROADMAP.md",
        "DECISIONS.md",
        "INTEGRATIONS.md",
        "BENCHMARK_PLAN.md",
        "INTERNAL_BUILD_LOG.md",
        "docs/internal/01_architecture_and_data_flows.md",
        "notes.md",
        "docs/AGENTS.md",
        "docs/JOURNAL.md",
        "docs/DECISIONS.md",
        "docs/ROADMAP.md",
        "docs/notes.private.md",
        ".env",
        ".env.local",
        "backend/.env",
        "frontend/.env.local",
        "infra/cluster.secret.yaml",
        "compose.override.yaml",
        ".kube/config",
        "credentials.json",
        "id_ed25519",
        "backups/agentshield-20261226.dump",
        "backups/agentshield-20261226.dump.sha256",
        "local.dump",
        "trace.trace.jsonl",
        "capture.har",
        ".local/scratch.json",
        "artifacts/report.json",
        "benchmarks/raw/run1.jsonl",
        "benchmarks/reports/summary.json",
        "benchmarks/results/unreviewed.json",
        "backend/.venv/pyvenv.cfg",
        "frontend/node_modules/next/package.json",
        "frontend/.next/build-manifest.json",
    }
    public = {
        "README.md",
        "ARCHITECTURE.md",
        "BENCHMARK.md",
        "SECURITY.md",
        "THREAT_MODEL.md",
        "docs/DISASTER_RECOVERY.md",
        ".env.example",
        ".gitignore",
        ".gitattributes",
        ".github/workflows/ci.yml",
        "backend/pyproject.toml",
        "backend/uv.lock",
        "backend/src/agentshield/credentials/broker.py",
        "frontend/src/lib/api.ts",
        "frontend/src/lib/types.ts",
        "policies/agentshield/authz.rego",
        "infra/docker-compose.yml",
        "infra/scripts/backup_postgres.sh",
        "infra/scripts/restore_postgres.sh",
        "benchmarks/scenarios/held_out/synthetic_enterprise_held_out.json",
        "benchmarks/results/published/synthetic_enterprise_v1_held_out_m4/manifest.json",
    }
    proc = subprocess.run(
        [_git_bin(), "check-ignore", "--no-index", "--", *sorted(private | public)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode in {0, 1}, proc.stderr
    assert set(proc.stdout.splitlines()) == private


def test_no_ignored_files_in_index() -> None:
    """No file matching .gitignore rules may remain tracked in the Git index."""
    tracked = subprocess.check_output(
        [_git_bin(), "ls-files", "--cached", "--ignored", "--exclude-from=.gitignore"],
        cwd=REPO_ROOT,
        text=True,
    )
    assert not tracked.strip(), f"Files tracked despite repository exclusions:\n{tracked}"
