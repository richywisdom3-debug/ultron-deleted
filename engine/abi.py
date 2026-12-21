"""ABI loading, canonical typing, calldata encoding and decode validation."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_utils import function_abi_to_4byte_selector, keccak

from engine.errors import AbiError

_ARRAY_SUFFIX = re.compile(r"^(.*)\[(\d*)\]$")
_SAMPLE_ADDRESS = "0x" + ("00" * 19) + "01"


def canonical_type(param: dict) -> str:
    typ = param["type"]
    if typ.startswith("tuple"):
        suffix = typ[5:]
        inner = ",".join(canonical_type(c) for c in param.get("components", []))
        return f"({inner}){suffix}"
    return typ


def _sample_base(typ: str, param: dict) -> Any:
    if typ.startswith("tuple"):
        return tuple(_sample_param(c) for c in param.get("components", []))
    if typ == "address":
        return _SAMPLE_ADDRESS
    if typ == "bool":
        return True
    if typ == "string":
        return "ultron"
    if typ == "bytes":
        return b"\x01\x02"
    if typ.startswith("bytes"):
        match = re.match(r"^bytes(\d+)$", typ)
        if not match:
            raise AbiError(f"unsupported ABI type: {typ}")
        return b"\x01" * int(match.group(1))
    if re.match(r"^u?int\d*$", typ):
        return 1
    raise AbiError(f"unsupported ABI type: {typ}")


def _sample_param(param: dict) -> Any:
    typ = param["type"]
    match = _ARRAY_SUFFIX.match(typ)
    if match:
        inner_typ, size = match.group(1), match.group(2)
        inner_param = dict(param, type=inner_typ)
        count = int(size) if size else 1
        return tuple(_sample_param(inner_param) for _ in range(count))
    return _sample_base(typ, param)


def _candidates(abi: list[dict], name: str) -> list[dict]:
    fns = [x for x in abi if x.get("type") == "function" and x.get("name") == name]
    if not fns:
        raise AbiError(f"function {name!r} not present in ABI")
    return fns


def _score_candidate(function: dict, values: list[Any]) -> int:
    """Rank an overload by how many arguments encode cleanly against it."""
    types = [canonical_type(i) for i in function.get("inputs", [])]
    if len(values) != len(types):
        return -1
    try:
        abi_encode(types, values)
        return len(types) + 1
    except Exception:
        return -1


def encode_call(abi: list[dict], name: str, args: list[Any] | tuple[Any, ...] | None = None) -> bytes:
    fns = _candidates(abi, name)
    values = list(args or [])
    if len(fns) > 1:
        scored = sorted((( _score_candidate(f, values), f) for f in fns), key=lambda x: x[0], reverse=True)
        if scored[0][0] >= 0:
            function = scored[0][1]
        else:
            # fall through to the first and let it report a useful error
            function = fns[0]
    else:
        function = fns[0]
    types = [canonical_type(i) for i in function.get("inputs", [])]
    if len(values) != len(types):
        raise AbiError(f"{name} expects {len(types)} args, got {len(values)}")
    try:
        encoded = abi_encode(types, values)
    except Exception as exc:
        raise AbiError(f"failed to encode {name}: {exc}") from exc
    return function_abi_to_4byte_selector(function) + encoded


def decode_return(abi: list[dict], name: str, payload: bytes) -> tuple[Any, ...]:
    fns = [x for x in abi if x.get("type") == "function" and x.get("name") == name]
    if not fns:
        raise AbiError(f"function {name!r} not present in ABI")
    types = [canonical_type(o) for o in fns[0].get("outputs", [])]
    if not types:
        return ()
    try:
        return tuple(abi_decode(types, payload))
    except Exception as exc:
        raise AbiError(f"failed to decode {name} return: {exc}") from exc


def event_topic(abi: list[dict], name: str) -> str:
    events = [x for x in abi if x.get("type") == "event" and x.get("name") == name]
    if not events:
        raise AbiError(f"event {name!r} not present in ABI")
    event = events[0]
    signature = f"{name}({','.join(canonical_type(i) for i in event['inputs'])})"
    return "0x" + keccak(text=signature).hex()


def encode_event_topic(signature: str) -> str:
    return "0x" + keccak(text=signature).hex()


def validate_abi_function(function: dict) -> None:
    if function.get("type") != "function" or not function.get("name"):
        raise AbiError("ABI entry is not a named function")
    inputs = function.get("inputs", [])
    types = [canonical_type(i) for i in inputs]
    values = [_sample_param(i) for i in inputs]
    try:
        encoded_input = abi_encode(types, values)
        abi_decode(types, encoded_input)
    except Exception as exc:
        raise AbiError(f"input encode/decode failed for {function['name']}: {exc}") from exc

    outputs = function.get("outputs", [])
    out_types = [canonical_type(o) for o in outputs]
    if out_types:
        out_values = [_sample_param(o) for o in outputs]
        try:
            encoded_output = abi_encode(out_types, out_values)
            abi_decode(out_types, encoded_output)
        except Exception as exc:
            raise AbiError(f"output encode/decode failed for {function['name']}: {exc}") from exc


def load_abi_file(path: Path) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise AbiError(f"cannot parse ABI {path}: {exc}") from exc
    if not isinstance(data, list) or not data:
        raise AbiError(f"ABI {path} must be a non-empty JSON array")
    return data
