"""Revert and trace decoding for simulation output."""
from __future__ import annotations

from typing import Any

from eth_utils import keccak

_ERROR_STRING_SELECTOR = "0x08c379a0"
_PANIC_SELECTOR = "0x4e487b71"
_CUSTOM_ERROR_MIN_BYTES = 4


def decode_revert(data: str | bytes | None) -> dict:
    """Decode revert data: Error(string), Panic(uint256) or custom error."""
    if data is None:
        return {"decoded": False, "kind": "empty", "reason": "no revert data"}
    raw = bytes.fromhex(data[2:]) if isinstance(data, str) and data.startswith("0x") else (
        data if isinstance(data, (bytes, bytearray)) else b"")
    if len(raw) < 4:
        return {"decoded": False, "kind": "empty", "reason": "no revert data"}
    selector = "0x" + raw[:4].hex()
    if selector == _ERROR_STRING_SELECTOR:
        try:
            from eth_abi import decode as abi_decode
            (reason,) = abi_decode(["string"], raw[4:])
            return {"decoded": True, "kind": "error_string", "reason": reason, "selector": selector}
        except Exception as exc:
            return {"decoded": False, "kind": "error_string", "reason": f"decode failed: {exc}", "selector": selector}
    if selector == _PANIC_SELECTOR:
        try:
            from eth_abi import decode as abi_decode
            (code,) = abi_decode(["uint256"], raw[4:])
            return {"decoded": True, "kind": "panic", "code": int(code), "selector": selector,
                    "reason": f"panic 0x{int(code):x}"}
        except Exception as exc:
            return {"decoded": False, "kind": "panic", "reason": f"decode failed: {exc}", "selector": selector}
    return {"decoded": False, "kind": "custom_error", "selector": selector,
            "reason": "unregistered custom error", "data": "0x" + raw[4:].hex()}


def decode_trace_revert(trace: dict) -> dict:
    """Extract revert information from an anvil callTracer result."""
    if not isinstance(trace, dict):
        return {"error": None, "reverted": False}
    error = trace.get("error")
    reverted = bool(trace.get("reverted", False))
    output = trace.get("output")
    info: dict[str, Any] = {"error": error, "reverted": reverted}
    if reverted:
        if isinstance(output, str) and output.startswith("0x") and len(output) > 2:
            info["decoded"] = decode_revert(output)
        elif isinstance(error, str) and error.startswith("execution reverted"):
            # anvil sometimes attaches raw data after "execution reverted: "
            tail = error.split(":", 1)[1].strip() if ":" in error else ""
            info["decoded"] = decode_revert(tail) if tail.startswith("0x") else {"decoded": False, "reason": error}
    # walk nested calls for the deepest revert
    calls = trace.get("calls") or []
    nested = []
    for c in calls:
        if isinstance(c, dict) and (c.get("reverted") or c.get("error")):
            nested.append({"from": c.get("from"), "to": c.get("to"), "error": c.get("error"),
                           "decoded": decode_trace_revert(c).get("decoded")})
    if nested:
        info["nested"] = nested
    return info


def selector_for(signature: str) -> str:
    return "0x" + keccak(text=signature)[:4].hex()
