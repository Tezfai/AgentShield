"""Unit tests for typed tools, canonicalizer, redaction pipeline, and fail-closed config."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.config.settings import Settings
from agentshield.gateway.canonicalizer import (
    CanonicalizationError,
    canonical_sha256,
    canonicalize_json,
)
from agentshield.redaction.redactor import RedactionPipeline
from agentshield.tools.builtin import (
    AddNumbersInput,
    AddNumbersTool,
    LookupCatalogInput,
    LookupCatalogTool,
)


async def test_add_numbers_tool_valid() -> None:
    tool = AddNumbersTool()
    output = await tool.execute(AddNumbersInput(a=2, b=3.5))
    assert output.result == 5.5
    assert "5.5" in output.expression


def test_add_numbers_rejects_bool_and_extra_fields() -> None:
    with pytest.raises(ValidationError):
        AddNumbersInput.model_validate({"a": True, "b": 2})

    with pytest.raises(ValidationError):
        AddNumbersInput.model_validate({"a": 2, "b": 3, "unexpected": "smuggled"})


async def test_lookup_catalog_filters_synthetic_items() -> None:
    tool = LookupCatalogTool()
    result = await tool.execute(LookupCatalogInput(category="security", limit=5))
    assert result.total == 1
    assert result.items[0].sku == "AS-GW-001"
    assert result.sensitivity == "public"


def test_canonicalizer_deterministic_and_nfc_normalized() -> None:
    h1 = canonical_sha256({"b": 1, "a": "caf\u00e9"})
    h2 = canonical_sha256({"a": "cafe\u0301", "b": 1})
    assert h1 == h2
    assert canonicalize_json({"z": 1, "a": 2}) == '{"a":2,"z":1}'


def test_canonicalizer_rejects_control_bytes_depth_and_nan() -> None:
    with pytest.raises(CanonicalizationError, match="control character"):
        canonicalize_json({"text": "hello\x00world"})

    with pytest.raises(CanonicalizationError, match="Non-finite"):
        canonicalize_json({"n": float("nan")})

    deep: dict[str, object] = {}
    cursor = deep
    for _ in range(15):
        nxt: dict[str, object] = {}
        cursor["nested"] = nxt
        cursor = nxt
    with pytest.raises(CanonicalizationError, match="nesting depth"):
        canonicalize_json(deep, max_depth=5)

    with pytest.raises(CanonicalizationError, match="Duplicate key"):
        canonicalize_json({"caf\u00e9": 1, "cafe\u0301": 2})


def test_redaction_pipeline_scrubs_secrets_keys_and_pii() -> None:
    runtime_secret = "super_secret_pepper_value_999"
    redactor = RedactionPipeline(runtime_secrets=[runtime_secret])
    payload = {
        "password": "MyPlaintextPassword123!",
        "api_key": "internal-token-val",
        "safe_note": (
            f"Leaked {runtime_secret} and sk-proj-abcdefghijklmnopqrstuvwxyz123456 "
            "and SSN 123-45-6789 and ags_live_1234abcd_secretpayload1234567890"
        ),
        "count": 42,
    }
    redacted = redactor.redact_value(payload)
    serialized = str(redacted)
    assert "MyPlaintextPassword123!" not in serialized
    assert "internal-token-val" not in serialized
    assert runtime_secret not in serialized
    assert "sk-proj-abcdefghijklmnopqrstuvwxyz123456" not in serialized
    assert "123-45-6789" not in serialized
    assert "ags_live_1234abcd_secretpayload1234567890" not in serialized
    assert "[REDACTED:SENSITIVE_FIELD:sha256=" in redacted["password"]
    assert "[REDACTED:RUNTIME_SECRET:sha256=" in redacted["safe_note"]
    assert "[REDACTED:OPENAI_KEY:sha256=" in redacted["safe_note"]
    assert "[REDACTED:SSN:sha256=" in redacted["safe_note"]
    assert "[REDACTED:AGENTSHIELD_KEY:sha256=" in redacted["safe_note"]
    assert redacted["count"] == 42


def test_settings_enforces_fail_closed_invariant() -> None:
    with pytest.raises(ValidationError, match="fail-closed"):
        Settings(policy_fail_closed=False)
