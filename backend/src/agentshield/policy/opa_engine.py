"""Open Policy Agent (OPA) REST adapter implementing the pluggable PolicyEngine protocol."""

from __future__ import annotations

import re
import uuid
from typing import Any

import httpx

from agentshield.policy.interface import (
    PolicyDecision,
    PolicyInput,
    PolicyObligations,
)

PACKAGE_DECL_RE = re.compile(r"^\s*package\s+agentshield\.authz\s*$", re.MULTILINE)


class OPAEngineError(RuntimeError):
    """Raised when OPA is unreachable, times out, or returns an unexpected payload."""


class OPACompilationError(ValueError):
    """Raised when candidate Rego source fails OPA syntax or type compilation."""


def rewrite_to_ephemeral_package(rego_source: str, ephemeral_pkg: str) -> str:
    """Validate `package agentshield.authz` header and rewrite it for isolated compilation/sim."""
    if not PACKAGE_DECL_RE.search(rego_source):
        raise OPACompilationError(
            "Policy source must declare `package agentshield.authz` on its own line"
        )
    return PACKAGE_DECL_RE.sub(f"package {ephemeral_pkg}", rego_source, count=1)


def _parse_opa_decision_payload(
    raw_result: Any,
    *,
    policy_version: str,
) -> PolicyDecision:
    if not isinstance(raw_result, dict):
        raise OPAEngineError("OPA decision result missing or not a JSON object")

    effect = raw_result.get("effect")
    matched_rule_ids = raw_result.get("matched_rule_ids")
    rationale = raw_result.get("rationale")
    obligations_raw = raw_result.get("obligations", {})

    if not isinstance(matched_rule_ids, list) or not matched_rule_ids:
        raise OPAEngineError("OPA decision must include a non-empty matched_rule_ids list")
    if not isinstance(rationale, str) or not rationale.strip():
        raise OPAEngineError("OPA decision must include a non-empty rationale string")

    obligations = PolicyObligations.model_validate(
        obligations_raw if isinstance(obligations_raw, dict) else {}
    )
    return PolicyDecision.model_validate(
        {
            "effect": effect,
            "policy_version": policy_version,
            "matched_rule_ids": matched_rule_ids,
            "rationale": rationale,
            "obligations": obligations.model_dump(),
        }
    )


class OPAPolicyEngine:
    """Fail-closed OPA HTTP client supporting live evaluation, validation, and isolated sim."""

    ACTIVE_POLICY_ID = "agentshield/authz"
    ACTIVE_DATA_PATH = "/v1/data/agentshield/authz/decision"

    def __init__(
        self,
        *,
        opa_url: str,
        timeout_ms: int = 1000,
        active_policy_version: str = "opa-uninitialized",
    ) -> None:
        self._opa_url = opa_url.rstrip("/")
        self._timeout = httpx.Timeout(timeout_ms / 1000.0)
        self._client = httpx.AsyncClient(base_url=self._opa_url, timeout=self._timeout)
        self._active_policy_version = active_policy_version

    @property
    def active_policy_version(self) -> str:
        return self._active_policy_version

    async def close(self) -> None:
        await self._client.aclose()

    async def health_check(self) -> bool:
        try:
            resp = await self._client.get("/health")
            return resp.status_code == 200
        except httpx.HTTPError:
            return False

    async def push_active_policy(self, *, rego_source: str, version_label: str) -> None:
        """Compile and activate the authoritative `agentshield.authz` Rego policy in OPA."""
        if not PACKAGE_DECL_RE.search(rego_source):
            raise OPACompilationError(
                "Policy source must declare `package agentshield.authz` on its own line"
            )
        try:
            resp = await self._client.put(
                f"/v1/policies/{self.ACTIVE_POLICY_ID}",
                content=rego_source.encode("utf-8"),
                headers={"Content-Type": "text/plain; charset=utf-8"},
            )
        except httpx.HTTPError as exc:
            raise OPAEngineError(f"Failed to push active policy to OPA: {exc}") from exc

        if resp.status_code == 400:
            raise OPACompilationError(self._extract_opa_error(resp))
        if resp.status_code != 200:
            raise OPAEngineError(f"OPA rejected policy activation with HTTP {resp.status_code}")

        self._active_policy_version = version_label

    async def validate_rego(self, rego_source: str) -> None:
        """Compile candidate Rego in an isolated temporary module without affecting live rules."""
        temp_pkg = f"agentshield_validate_{uuid.uuid4().hex[:12]}"
        rewritten = rewrite_to_ephemeral_package(rego_source, temp_pkg)
        policy_path = f"/v1/policies/{temp_pkg}"
        try:
            resp = await self._client.put(
                policy_path,
                content=rewritten.encode("utf-8"),
                headers={"Content-Type": "text/plain; charset=utf-8"},
            )
            if resp.status_code == 400:
                raise OPACompilationError(self._extract_opa_error(resp))
            if resp.status_code != 200:
                raise OPAEngineError(f"OPA validation returned HTTP {resp.status_code}")
        except httpx.HTTPError as exc:
            raise OPAEngineError(f"OPA unreachable during policy validation: {exc}") from exc
        finally:
            try:
                await self._client.delete(policy_path)
            except httpx.HTTPError:
                pass

    async def simulate_rego(
        self,
        *,
        rego_source: str,
        policy_input: PolicyInput,
        version_label: str,
    ) -> PolicyDecision:
        """Evaluate candidate Rego against PolicyInput inside a temporary isolated OPA package."""
        temp_pkg = f"agentshield_sim_{uuid.uuid4().hex[:12]}"
        rewritten = rewrite_to_ephemeral_package(rego_source, temp_pkg)
        policy_path = f"/v1/policies/{temp_pkg}"
        query_path = f"/v1/data/{temp_pkg}/decision"
        try:
            put_resp = await self._client.put(
                policy_path,
                content=rewritten.encode("utf-8"),
                headers={"Content-Type": "text/plain; charset=utf-8"},
            )
            if put_resp.status_code == 400:
                raise OPACompilationError(self._extract_opa_error(put_resp))
            if put_resp.status_code != 200:
                raise OPAEngineError(
                    f"OPA simulation upload failed with HTTP {put_resp.status_code}"
                )

            eval_resp = await self._client.post(
                query_path,
                json={"input": policy_input.model_dump(mode="json")},
            )
            if eval_resp.status_code != 200:
                raise OPAEngineError(
                    f"OPA simulation eval failed with HTTP {eval_resp.status_code}"
                )
            body = eval_resp.json()
            return _parse_opa_decision_payload(body.get("result"), policy_version=version_label)
        except httpx.HTTPError as exc:
            raise OPAEngineError(f"OPA unreachable during simulation: {exc}") from exc
        finally:
            try:
                await self._client.delete(policy_path)
            except httpx.HTTPError:
                pass

    async def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        """Evaluate live active Rego policy; raises OPAEngineError on any fault (fail-closed)."""
        try:
            resp = await self._client.post(
                self.ACTIVE_DATA_PATH,
                json={"input": policy_input.model_dump(mode="json")},
            )
        except httpx.HTTPError as exc:
            raise OPAEngineError(f"OPA evaluation request failed: {exc}") from exc

        if resp.status_code != 200:
            raise OPAEngineError(f"OPA returned unexpected HTTP {resp.status_code}")

        try:
            body = resp.json()
        except ValueError as exc:
            raise OPAEngineError("OPA returned non-JSON response") from exc

        return _parse_opa_decision_payload(
            body.get("result"),
            policy_version=self._active_policy_version,
        )

    @staticmethod
    def _extract_opa_error(resp: httpx.Response) -> str:
        try:
            payload = resp.json()
            errors = payload.get("errors")
            if isinstance(errors, list) and errors:
                messages = [str(err.get("message", err)) for err in errors]
                return "; ".join(messages)
            return str(payload.get("message", "Invalid Rego syntax"))
        except ValueError:
            return "Invalid Rego syntax"
