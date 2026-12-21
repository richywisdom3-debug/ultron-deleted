"""Shared dynamic-detector base: a fork-proved finding.

Every detector produces candidate exploit paths and proves each one on a
pinned anvil fork. Nothing is emitted as a finding until the fork simulation
reproduces a non-zero balance delta.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from eth_abi import decode as abi_decode
from eth_utils import keccak

from engine.abi import decode_return, encode_call
from engine.data import DataRepository
from engine.rpc.router import RpcRouter


@dataclass
class DetectorFinding:
    class_: str
    detector: str
    target: str
    chain_id: int
    severity: str = "medium"
    confidence: float = 0.5
    evidence: dict = field(default_factory=dict)
    exploit_path: list[dict] = field(default_factory=list)
    sim_profit_usd: float = 0.0
    gas_est: int = 0

    def as_dict(self) -> dict:
        return {
            "class": self.class_, "detector": self.detector, "target": self.target,
            "chain_id": self.chain_id, "severity": self.severity,
            "confidence": self.confidence, "evidence": self.evidence,
            "exploit_path": self.exploit_path, "sim_profit_usd": self.sim_profit_usd,
            "gas_est": self.gas_est,
        }


class DetectorBase:
    class_name = "generic"

    def __init__(self, repo: DataRepository, router: RpcRouter):
        self.repo = repo
        self.router = router
        self.chain = router.chain

    def _has_code(self, address: str, block: int) -> bool:
        try:
            code = self.router.get_code(address, block=block)
            return bool(code and code != "0x")
        except Exception:
            return False

    def _storage(self, address: str, slot: str, block: int) -> str:
        try:
            return self.router.get_storage_at(address, slot, block=block)
        except Exception:
            return "0x" + "00" * 32

    def _selector(self, signature: str) -> str:
        return "0x" + keccak(text=signature)[:4].hex()

    def _call(self, to: str, data: str, block: int, from_address: str | None = None) -> str | None:
        try:
            return self.router.eth_call(to, data, block=block, from_address=from_address)
        except Exception:
            return None

    def detect(self, address: str, block: int | None = None) -> list[DetectorFinding]:
        raise NotImplementedError

    def _hex(self, raw: str | None) -> bytes:
        if not raw:
            return b""
        return bytes.fromhex(raw[2:]) if raw.startswith("0x") else bytes.fromhex(raw)
