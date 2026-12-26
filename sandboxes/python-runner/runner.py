"""Minimal ephemeral tool runner executed inside hardened Docker sandbox containers.

Reads a single base64-encoded JSON execution envelope from AGENTSHIELD_PAYLOAD_B64,
immediately removes it from os.environ before executing any handler, and emits a
strict JSON envelope to stdout.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from typing import Any


def _handle_json_transform(args: dict[str, Any]) -> dict[str, Any]:
    numbers = args.get("numbers", [])
    if not isinstance(numbers, list) or not all(
        isinstance(x, int | float) and not isinstance(x, bool) for x in numbers
    ):
        raise ValueError("numbers must be a list of finite numeric values")
    operation = str(args.get("operation", "sum"))
    if operation == "sum":
        value = float(sum(numbers))
    elif operation == "mean":
        if not numbers:
            raise ValueError("numbers cannot be empty for mean")
        value = float(sum(numbers)) / len(numbers)
    elif operation == "max":
        if not numbers:
            raise ValueError("numbers cannot be empty for max")
        value = float(max(numbers))
    elif operation == "min":
        if not numbers:
            raise ValueError("numbers cannot be empty for min")
        value = float(min(numbers))
    else:
        raise ValueError(f"Unsupported operation: {operation}")
    return {"operation": operation, "count": len(numbers), "value": value}


def _handle_python_snippet(args: dict[str, Any]) -> dict[str, Any]:
    """Execute a bounded Python snippet inside the OS/container-isolated sandbox.

    Security isolation relies strictly on the hardened Docker container boundary
    (--network=none, --read-only, --cap-drop=ALL, non-root UID 65532, --pids-limit,
    memory/CPU caps, and host-enforced SIGKILL timeout), never on Python AST tricks.
    """
    code = args.get("code")
    if not isinstance(code, str) or not code.strip():
        raise ValueError("code must be a non-empty string")
    context = args.get("context", {})
    if not isinstance(context, dict):
        raise ValueError("context must be a JSON object")

    namespace: dict[str, Any] = {"context": context, "result": None}
    exec(code, namespace, namespace)  # noqa: S102
    raw_result = namespace.get("result")
    # Ensure JSON serializability before returning across the container boundary.
    json.dumps(raw_result)
    return {"result": raw_result}


HANDLERS = {
    "json_transform": _handle_json_transform,
    "python_snippet": _handle_python_snippet,
}


def main() -> int:
    encoded = os.environ.pop("AGENTSHIELD_PAYLOAD_B64", None)
    if not encoded:
        sys.stdout.write(
            json.dumps({"ok": False, "error_type": "MissingPayload", "error": "Missing payload"})
        )
        return 1

    try:
        envelope = json.loads(base64.b64decode(encoded.encode("ascii")).decode("utf-8"))
        handler_name = str(envelope.get("handler", ""))
        args = envelope.get("args", {})
        if handler_name not in HANDLERS:
            raise ValueError(f"Unknown sandbox handler: {handler_name}")
        if not isinstance(args, dict):
            raise ValueError("args must be a JSON object")
        output = HANDLERS[handler_name](args)
        sys.stdout.write(json.dumps({"ok": True, "output": output}))
        return 0
    except Exception as exc:
        sys.stdout.write(
            json.dumps(
                {
                    "ok": False,
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:500],
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
