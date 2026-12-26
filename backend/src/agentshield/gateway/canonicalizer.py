"""Strict JSON hygiene validation and RFC 8785 (JCS)-aligned canonicalization."""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from typing import Any


class CanonicalizationError(ValueError):
    """Raised when input JSON violates structural, encoding, or safety bounds."""


def _is_forbidden_control_char(ch: str) -> bool:
    code = ord(ch)
    if code == 0x00 or code == 0x7F:
        return True
    # Permit standard JSON whitespace (\t=0x09, \n=0x0A, \r=0x0D); reject other C0 controls
    return code < 0x20 and code not in (0x09, 0x0A, 0x0D)


def sanitize_and_validate(
    value: Any,
    *,
    max_depth: int = 10,
    max_string_length: int = 16384,
    _depth: int = 0,
) -> Any:
    """Validate structure/control bytes and normalize Unicode strings to NFC.

    Rejects dangerous payloads rather than silently stripping characters.
    """
    if _depth > max_depth:
        raise CanonicalizationError(f"JSON nesting depth exceeds limit of {max_depth}")

    if value is None or isinstance(value, bool):
        return value

    if isinstance(value, int):
        return value

    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError("Non-finite floating point values are prohibited")
        # Normalize -0.0 to 0.0 per RFC 8785
        return 0.0 if value == 0.0 else value

    if isinstance(value, str):
        if len(value) > max_string_length:
            raise CanonicalizationError(
                f"String length {len(value)} exceeds maximum {max_string_length}"
            )
        for ch in value:
            if _is_forbidden_control_char(ch):
                raise CanonicalizationError(
                    f"Forbidden control character U+{ord(ch):04X} rejected in input"
                )
        return unicodedata.normalize("NFC", value)

    if isinstance(value, list):
        return [
            sanitize_and_validate(
                item,
                max_depth=max_depth,
                max_string_length=max_string_length,
                _depth=_depth + 1,
            )
            for item in value
        ]

    if isinstance(value, dict):
        normalized_dict: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalizationError("All JSON object keys must be strings")
            norm_key = sanitize_and_validate(
                k,
                max_depth=max_depth,
                max_string_length=256,
                _depth=_depth + 1,
            )
            if norm_key in normalized_dict:
                raise CanonicalizationError(
                    f"Duplicate key detected after Unicode NFC normalization: {norm_key!r}"
                )
            normalized_dict[norm_key] = sanitize_and_validate(
                v,
                max_depth=max_depth,
                max_string_length=max_string_length,
                _depth=_depth + 1,
            )
        return normalized_dict

    raise CanonicalizationError(
        f"Unsupported value type for canonical JSON: {type(value).__name__}"
    )


def canonicalize_json(
    value: Any,
    *,
    max_depth: int = 10,
    max_payload_bytes: int = 65536,
) -> str:
    """Validate and serialize a JSON value into deterministic canonical UTF-8 JSON."""
    cleaned = sanitize_and_validate(value, max_depth=max_depth)
    canonical = json.dumps(
        cleaned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    if len(canonical.encode("utf-8")) > max_payload_bytes:
        raise CanonicalizationError(
            f"Canonical JSON payload exceeds limit of {max_payload_bytes} bytes"
        )
    return canonical


def canonical_sha256(
    value: Any,
    *,
    max_depth: int = 10,
    max_payload_bytes: int = 65536,
) -> str:
    """Compute SHA-256 hex digest of a canonicalized JSON payload."""
    canonical = canonicalize_json(
        value,
        max_depth=max_depth,
        max_payload_bytes=max_payload_bytes,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
