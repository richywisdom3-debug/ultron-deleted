"""Static tier: optional slither when on PATH + lightweight bytecode heuristics."""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any

from engine.rpc.router import RpcRouter

DELEGATECALL_SIG = "f4"
_REENTRANCY_HINTS = ("CALL", "SSTORE", "DELEGATECALL")


@dataclass
class StaticHit:
    address: str
    kind: str
    severity: str
    detail: str

    def as_dict(self) -> dict:
        return {"address": self.address, "kind": self.kind, "severity": self.severity, "detail": self.detail}


class StaticTier:
    def __init__(self, repo: Any, router: RpcRouter):
        self.repo = repo
        self.router = router
        self.slither = shutil.which("slither")

    def bytecode_hits(self, address: str, block: int | None = None) -> list[StaticHit]:
        head = block if block is not None else self.router.latest_block_number()
        code = self.router.get_code(address, block=head)
        if not code or code == "0x":
            return []
        hexcode = code[2:].lower()
        hits: list[StaticHit] = []
        # delegatecall opcode (0xf4) => proxy candidate
        if "f4" in hexcode and len(hexcode) > 200:
            hits.append(StaticHit(address, "delegatecall", "info",
                                  "bytecode may use delegatecall (proxy candidate)"))
        # private selfdestruct-ish patterns are not decidable statically; report unknown
        return hits

    def slither_scan(self, directory: str) -> list[StaticHit]:
        if not self.slither:
            return []
        try:
            proc = subprocess.run([self.slither, directory, "--json"],
                                  capture_output=True, text=True, timeout=120)
        except Exception:
            return []
        if proc.returncode not in (0, 1):
            return []
        try:
            import json
            data = json.loads(proc.stdout or "{}")
        except Exception:
            return []
        hits: list[StaticHit] = []
        for det in data.get("results", {}).get("detectors", []) if isinstance(data, dict) else []:
            hits.append(StaticHit(
                address=directory, kind=det.get("check", "slither"),
                severity=det.get("impact", "low"), detail=det.get("description", "")[:200],
            ))
        return hits
