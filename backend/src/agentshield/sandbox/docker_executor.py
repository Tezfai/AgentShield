"""Hardened ephemeral Docker container executor over the Docker Engine HTTP API.

Security profile enforced on EVERY sandbox container (non-overridable):
- NetworkMode: "none" + NetworkDisabled: True (zero network access)
- ReadonlyRootfs: True + /tmp tmpfs with rw,noexec,nosuid,size=<cap>
- CapDrop: ["ALL"] + SecurityOpt: ["no-new-privileges:true"]
- User: "65532:65532" (non-root sandbox UID/GID)
- PidsLimit, Memory == MemorySwap (no swap escape), NanoCpus caps
- Host-enforced asyncio timeout with immediate SIGKILL + guaranteed force removal in finally
- Supports connecting via Unix socket OR a restricted HTTP Docker socket proxy URL
"""

from __future__ import annotations

import asyncio
import base64
import json
import struct
import time
from dataclasses import dataclass
from typing import Any

import httpx

from agentshield.config.settings import Settings
from agentshield.telemetry.metrics import MetricsCollector
from agentshield.telemetry.tracing import TelemetryManager


class SandboxError(Exception):
    """Base error raised by the Docker sandbox executor."""


class SandboxUnavailableError(SandboxError):
    """Raised fail-closed when Docker daemon or sandbox image is unavailable."""


class SandboxTimeoutError(SandboxError):
    """Raised when a sandbox container exceeds its timeout and is forcibly SIGKILLed."""


class SandboxExecutionError(SandboxError):
    """Raised when sandboxed code returns an error or invalid output envelope."""


@dataclass(frozen=True, slots=True)
class SandboxResult:
    """Structured result from a single ephemeral sandbox container invocation."""

    output: dict[str, Any]
    sandbox_latency_ms: float
    container_id: str
    exit_code: int
    stderr_excerpt: str = ""


def demux_docker_logs(raw: bytes, *, max_bytes: int = 65536) -> tuple[bytes, bytes]:
    """Demultiplex Docker Engine non-TTY log frames into bounded (stdout, stderr)."""
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    pos = 0
    total = len(raw)

    while pos + 8 <= total:
        stream_type, frame_len = struct.unpack(">BxxxI", raw[pos : pos + 8])
        pos += 8
        if frame_len == 0:
            continue
        frame_end = min(pos + frame_len, total)
        payload = raw[pos:frame_end]
        pos = frame_end
        if stream_type == 1:
            remaining = max_bytes - stdout_len
            if remaining > 0:
                clipped = payload[:remaining]
                stdout_chunks.append(clipped)
                stdout_len += len(clipped)
        elif stream_type == 2:
            remaining = max_bytes - stderr_len
            if remaining > 0:
                clipped = payload[:remaining]
                stderr_chunks.append(clipped)
                stderr_len += len(clipped)

    return b"".join(stdout_chunks), b"".join(stderr_chunks)


class DockerSandboxExecutor:
    """Executes handlers inside ephemeral hardened Docker containers with strict cleanup."""

    def __init__(
        self,
        settings: Settings,
        *,
        telemetry: TelemetryManager | None = None,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self._settings = settings
        self._telemetry = telemetry
        self._metrics = metrics
        self._client = self._build_client(settings)

    @staticmethod
    def _build_client(settings: Settings) -> httpx.AsyncClient:
        if settings.sandbox_docker_url:
            return httpx.AsyncClient(
                base_url=settings.sandbox_docker_url.rstrip("/"),
                timeout=httpx.Timeout(30.0, connect=5.0),
            )
        transport = httpx.AsyncHTTPTransport(uds=settings.sandbox_docker_socket)
        return httpx.AsyncClient(
            transport=transport,
            base_url="http://docker",
            timeout=httpx.Timeout(30.0, connect=5.0),
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def health_check(self) -> bool:
        """Verify Docker Engine API responsiveness and sandbox image availability."""
        try:
            ping = await self._client.get("/_ping", timeout=2.0)
            if ping.status_code != 200:
                return False
            img = await self._client.get(
                f"/images/{self._settings.sandbox_python_image}/json",
                timeout=2.0,
            )
            return img.status_code == 200
        except httpx.HTTPError:
            return False

    def build_container_spec(
        self,
        *,
        tool_name: str,
        handler: str,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        """Build the immutable hardened Docker container creation payload."""
        envelope = json.dumps({"handler": handler, "args": args}, separators=(",", ":"))
        payload_b64 = base64.b64encode(envelope.encode("utf-8")).decode("ascii")
        memory_bytes = self._settings.sandbox_memory_mb * 1024 * 1024

        return {
            "Image": self._settings.sandbox_python_image,
            "User": "65532:65532",
            "NetworkDisabled": True,
            "AttachStdin": False,
            "AttachStdout": True,
            "AttachStderr": True,
            "Tty": False,
            "Env": [
                f"AGENTSHIELD_PAYLOAD_B64={payload_b64}",
                "PYTHONDONTWRITEBYTECODE=1",
                "PYTHONUNBUFFERED=1",
            ],
            "Labels": {
                "agentshield.managed": "true",
                "agentshield.tool": tool_name,
            },
            "HostConfig": {
                "NetworkMode": "none",
                "ReadonlyRootfs": True,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "PidsLimit": self._settings.sandbox_pids_limit,
                "Memory": memory_bytes,
                "MemorySwap": memory_bytes,
                "NanoCpus": self._settings.sandbox_nano_cpus,
                "Tmpfs": {
                    "/sandbox": f"rw,noexec,nosuid,size={self._settings.sandbox_tmpfs_mb}m",
                },
                "AutoRemove": False,
            },
        }

    async def run_handler(
        self,
        *,
        tool_name: str,
        handler: str,
        args: dict[str, Any],
        timeout_seconds: float,
    ) -> SandboxResult:
        """Create, execute, wait/kill on timeout, read output, and unconditionally remove."""
        if self._telemetry is None:
            result = await self._run_handler_impl(
                tool_name=tool_name,
                handler=handler,
                args=args,
                timeout_seconds=timeout_seconds,
            )
            if self._metrics is not None:
                self._metrics.record_sandbox_execution(result.sandbox_latency_ms)
            return result
        with self._telemetry.start_span(
            "sandbox.docker.execute",
            tracer_name="agentshield.sandbox",
            attributes={
                "sandbox.image": self._settings.sandbox_python_image,
                "sandbox.tool_name": tool_name,
                "sandbox.memory_mb": self._settings.sandbox_memory_mb,
                "sandbox.pids_limit": self._settings.sandbox_pids_limit,
                "sandbox.timeout_seconds": timeout_seconds,
            },
        ) as span:
            result = await self._run_handler_impl(
                tool_name=tool_name,
                handler=handler,
                args=args,
                timeout_seconds=timeout_seconds,
            )
            span.set_attribute("sandbox.exit_code", result.exit_code)
            span.set_attribute("sandbox.latency_ms", result.sandbox_latency_ms)
            if self._metrics is not None:
                self._metrics.record_sandbox_execution(result.sandbox_latency_ms)
            return result

    async def _run_handler_impl(
        self,
        *,
        tool_name: str,
        handler: str,
        args: dict[str, Any],
        timeout_seconds: float,
    ) -> SandboxResult:
        started = time.perf_counter()
        spec = self.build_container_spec(tool_name=tool_name, handler=handler, args=args)
        container_id: str | None = None

        try:
            create_resp = await self._client.post("/containers/create", json=spec, timeout=5.0)
            if create_resp.status_code == 404:
                raise SandboxUnavailableError(
                    f"Sandbox image {self._settings.sandbox_python_image!r} not found"
                )
            if create_resp.status_code != 201:
                raise SandboxUnavailableError(
                    f"Sandbox container create failed (HTTP {create_resp.status_code})"
                )
            container_id = str(create_resp.json()["Id"])

            start_resp = await self._client.post(f"/containers/{container_id}/start", timeout=5.0)
            if start_resp.status_code not in {204, 304}:
                raise SandboxUnavailableError(
                    f"Sandbox container start failed (HTTP {start_resp.status_code})"
                )

            try:
                wait_resp = await asyncio.wait_for(
                    self._client.post(
                        f"/containers/{container_id}/wait",
                        timeout=max(timeout_seconds + 2.0, 5.0),
                    ),
                    timeout=timeout_seconds,
                )
            except TimeoutError as exc:
                await self._force_kill(container_id)
                raise SandboxTimeoutError(
                    f"Sandbox container exceeded timeout ({timeout_seconds:.2f}s) and was killed"
                ) from exc

            if wait_resp.status_code != 200:
                raise SandboxExecutionError(
                    f"Sandbox wait failed (HTTP {wait_resp.status_code})"
                )
            exit_code = int(wait_resp.json().get("StatusCode", -1))

            logs_resp = await self._client.get(
                f"/containers/{container_id}/logs",
                params={"stdout": "true", "stderr": "true"},
                timeout=5.0,
            )
            stdout_bytes, stderr_bytes = demux_docker_logs(
                logs_resp.content,
                max_bytes=self._settings.sandbox_max_output_bytes,
            )
            stdout_text = stdout_bytes.decode("utf-8", errors="replace").strip()
            stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()[:500]

            if not stdout_text:
                raise SandboxExecutionError(
                    f"Sandbox produced empty output (exit_code={exit_code})"
                )

            try:
                parsed = json.loads(stdout_text)
            except json.JSONDecodeError as exc:
                raise SandboxExecutionError(
                    f"Sandbox returned non-JSON output (exit_code={exit_code})"
                ) from exc

            if not isinstance(parsed, dict) or not parsed.get("ok"):
                err_type = (
                    parsed.get("error_type", "SandboxError")
                    if isinstance(parsed, dict)
                    else "Error"
                )
                err_msg = (
                    parsed.get("error", "Sandbox execution failed")
                    if isinstance(parsed, dict)
                    else "Failed"
                )
                raise SandboxExecutionError(f"{err_type}: {err_msg}")

            raw_output = parsed.get("output")
            if not isinstance(raw_output, dict):
                raise SandboxExecutionError("Sandbox handler output must be a JSON object")

            latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
            return SandboxResult(
                output=raw_output,
                sandbox_latency_ms=latency_ms,
                container_id=container_id[:12],
                exit_code=exit_code,
                stderr_excerpt=stderr_text,
            )
        except httpx.HTTPError as exc:
            raise SandboxUnavailableError(
                f"Docker sandbox daemon unreachable ({type(exc).__name__})"
            ) from exc
        finally:
            if container_id is not None:
                await self._force_remove(container_id)

    async def _force_kill(self, container_id: str) -> None:
        try:
            await self._client.post(
                f"/containers/{container_id}/kill",
                params={"signal": "SIGKILL"},
                timeout=3.0,
            )
        except httpx.HTTPError:
            pass

    async def _force_remove(self, container_id: str) -> None:
        try:
            await self._client.delete(
                f"/containers/{container_id}",
                params={"force": "true", "v": "true"},
                timeout=5.0,
            )
        except httpx.HTTPError:
            pass
