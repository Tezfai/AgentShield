"""Phase 4 sandboxed Docker execution and SSRF-guarded egress tools."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from agentshield.sandbox.docker_executor import DockerSandboxExecutor
from agentshield.sandbox.egress_proxy import SafeEgressProxy
from agentshield.tools.base import BaseTool


class RunSandboxedPythonInput(BaseModel):
    """Strict input schema for executing bounded Python inside an ephemeral Docker sandbox."""

    model_config = ConfigDict(extra="forbid")

    code: StrictStr = Field(min_length=1, max_length=4096)
    context: dict[str, Any] = Field(default_factory=dict)
    timeout_ms: StrictInt = Field(default=3000, ge=250, le=10000)


class RunSandboxedPythonOutput(BaseModel):
    """Structured result emitted by the hardened ephemeral Docker sandbox."""

    model_config = ConfigDict(extra="forbid")

    result: Any
    sandbox_latency_ms: float
    container_id: str
    exit_code: int


class RunSandboxedPythonTool(BaseTool[RunSandboxedPythonInput, RunSandboxedPythonOutput]):
    """Executes bounded Python snippets inside an isolated ephemeral Docker container.

    Enforces --network=none, --read-only, --cap-drop=ALL, non-root UID 65532,
    --pids-limit, CPU/memory limits, SIGKILL timeout, and guaranteed removal.
    """

    name = "RunSandboxedPython"
    version = "1.0.0"
    description = (
        "Execute a bounded Python snippet inside a hardened ephemeral Docker container "
        "(--network=none, --read-only, --cap-drop=ALL, non-root, strict CPU/RAM/PID/timeout caps)."
    )
    risk_tier = "high"
    side_effect_type = "read_only"
    output_sensitivity = "public"
    sandbox_profile = "docker_isolated"
    input_model = RunSandboxedPythonInput
    output_model = RunSandboxedPythonOutput

    def __init__(self, *, sandbox_executor: DockerSandboxExecutor) -> None:
        self._executor = sandbox_executor

    async def execute(
        self,
        validated_input: RunSandboxedPythonInput,
    ) -> RunSandboxedPythonOutput:
        sandbox_result = await self._executor.run_handler(
            tool_name=self.name,
            handler="python_snippet",
            args={
                "code": validated_input.code,
                "context": validated_input.context,
            },
            timeout_seconds=validated_input.timeout_ms / 1000.0,
        )
        return RunSandboxedPythonOutput(
            result=sandbox_result.output.get("result"),
            sandbox_latency_ms=sandbox_result.sandbox_latency_ms,
            container_id=sandbox_result.container_id,
            exit_code=sandbox_result.exit_code,
        )


class FetchAllowlistedURLInput(BaseModel):
    """Strict input schema for SSRF-guarded outbound HTTP GET requests."""

    model_config = ConfigDict(extra="forbid")

    url: StrictStr = Field(min_length=8, max_length=2048)


class FetchAllowlistedURLOutput(BaseModel):
    """Bounded sanitized response returned by SafeEgressProxy."""

    model_config = ConfigDict(extra="forbid")

    final_url: str
    pinned_ip: str
    status_code: int
    content_type: str
    body_text: str
    truncated: bool
    redirect_hops: int


class FetchAllowlistedURLTool(BaseTool[FetchAllowlistedURLInput, FetchAllowlistedURLOutput]):
    """Performs HTTP GET exclusively through SafeEgressProxy (SSRF/DNS-rebinding hardened)."""

    name = "FetchAllowlistedURL"
    version = "1.0.0"
    description = (
        "Fetch an allowlisted URL through AgentShield's SSRF-guarded egress proxy "
        "(post-DNS IP blocklisting, IP pinning, and redirect hop re-validation)."
    )
    risk_tier = "medium"
    side_effect_type = "external_egress"
    output_sensitivity = "internal"
    sandbox_profile = "egress_allowlisted"
    input_model = FetchAllowlistedURLInput
    output_model = FetchAllowlistedURLOutput

    def __init__(self, *, egress_proxy: SafeEgressProxy) -> None:
        self._egress = egress_proxy

    async def execute(
        self,
        validated_input: FetchAllowlistedURLInput,
    ) -> FetchAllowlistedURLOutput:
        resp = await self._egress.fetch_get(validated_input.url)
        return FetchAllowlistedURLOutput(
            final_url=resp.final_url,
            pinned_ip=resp.pinned_ip,
            status_code=resp.status_code,
            content_type=resp.content_type,
            body_text=resp.body_text,
            truncated=resp.truncated,
            redirect_hops=resp.redirect_hops,
        )
