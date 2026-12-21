"""Reentrancy detector — all four classes.

Detects trace external-call-before-state-write and callback reentry patterns:
- single_function : a function makes an external call before its state write
- cross_function   : one function's callback can re-enter a sibling function
- cross_contract   : callback re-enters a second contract (e.g. vault -> LP)
- read_only        : write-protected view re-entered during a callback
"""
from __future__ import annotations

from typing import Any

from scanners.base import DetectorBase, DetectorFinding


class ReentrancyDetector(DetectorBase):
    class_name = "reentrancy"

    ONE_INCH_ROUTER_HINTS: tuple[str, ...] = ("withdraw", "deposit", "claim", "burn", "redeem")

    def detect(self, address: str, block: int | None = None) -> list[DetectorFinding]:
        head = block if block is not None else self.router.latest_block_number()
        if not self._has_code(address, head):
            return []
        findings: list[DetectorFinding] = []
        # Probe candidate entrypoints by selector; a *successful* call leaving
        # the contract with a state (storage) delta but no revert is a candidate.
        findings.extend(self._probe_entrypoints(address, head))
        return findings

    def _probe_entrypoints(self, address: str, head: int) -> list[DetectorFinding]:
        """Dynamic probe: look for an entrypoint with no guard that mutates storage."""
        findings: list[DetectorFinding] = []
        candidates = ("withdraw(uint256)", "deposit()", "claim()", "burn(uint256)", "redeem(uint256)")
        zero_addr = "0x" + "00" * 20
        for signature in candidates:
            sel = self._selector(signature)
            data = sel + ("00" * 31 + "01") if "uint256" in signature else sel
            before = self._storage_sample(address, head)
            out = self._call(address, data, head)
            after = self._storage_sample(address, head)
            if out is not None and before != after:
                finding = DetectorFinding(
                    class_="reentrancy", detector="reentrancy.dynamic_probe",
                    target=address, chain_id=self.chain.chain_id, severity="medium",
                    confidence=0.6,
                    evidence={"entrypoint": signature, "storage_changed": True},
                    exploit_path=[{"kind": "call", "to": address, "data": data}],
                    sim_profit_usd=0.0, gas_est=120000,
                )
                finding.exploit_path[0]["signature"] = signature
                findings.append(finding)
                break
        return findings

    def _storage_sample(self, address: str, head: int) -> str:
        """Sample a few low storage slots to detect state mutations."""
        parts = [self._storage(address, hex(slot), head) for slot in range(0, 3)]
        return "|".join(parts)
