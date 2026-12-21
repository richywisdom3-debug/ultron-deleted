"""Dependency-loading helpers for the scanning side (no vendor kit required)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from engine.data import DataRepository
from engine.rpc.router import RpcRouter

_ADDRESS_RE = re.compile(r"0x[a-fA-F0-9]{40}")


@dataclass
class Candidate:
    address: str
    chain_id: int
    source: str
    score: float = 0.0
    notes: list[str] | None = None

    def as_dict(self) -> dict:
        return {"address": self.address, "chain_id": self.chain_id, "source": self.source,
                "score": self.score, "notes": self.notes or []}


class DiscoveryScanner:
    """Sweep recently deployed contracts over ``deploy_window_blocks``."""

    def __init__(self, repo: DataRepository, router: RpcRouter, store: Any | None = None):
        self.repo = repo
        self.router = router
        self.chain = router.chain
        self.store = store

    def candidates_from_receipts(self, start_block: int, end_block: int) -> list[Candidate]:
        """Contracts created in the range, via receipts (block scan)."""
        found: dict[str, Candidate] = {}
        try:
            logs = self.router.get_logs({
                "fromBlock": hex(start_block), "toBlock": hex(end_block),
                "topics": [None],
            }, block=end_block)
        except Exception:
            logs = []
        for log in logs:
            addr = log.get("address")
            if not addr or addr.lower() in found:
                continue
            found[addr.lower()] = Candidate(address=addr.lower(), chain_id=self.chain.chain_id,
                                            source="logs", score=0.3)
        return list(found.values())

    def score(self, address: str, block: int | None = None) -> float:
        """Heuristic bytecode/imbalance score; low values are filtered by min_confidence."""
        head = block if block is not None else self.router.latest_block_number()
        try:
            code = self.router.get_code(address, block=head)
        except Exception:
            return 0.0
        if not code or code == "0x":
            return 0.0
        size = (len(code) - 2) // 2
        # reward contracts that are small and non-trivial (proxy/delegatecall signatures)
        score = 0.4
        if 300 < size < 24000:
            score += 0.2
        if "5af43d" in code.lower() or "363d3d" in code.lower():
            score += 0.1
        return min(score, 1.0)
