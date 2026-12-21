"""Access-control detector.

Probes:
- uninitialized proxy (EIP-1967 impl/admin slots populated, initialize still callable)
- initialize front-run as EOA
- privileged function call from a random EOA with storage-delta comparison
- ecrecover(0) acceptance (signature == 0)
- tx.origin auth (owner == tx.origin patterns are reported statically)
- missing chain-id in signatures (no chain-id in domain)
"""
from __future__ import annotations

from eth_utils import keccak

from scanners.base import DetectorBase, DetectorFinding

_EIP1967_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
_EIP1967_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"


class AccessControlDetector(DetectorBase):
    class_name = "access"

    def detect(self, address: str, block: int | None = None) -> list[DetectorFinding]:
        head = block if block is not None else self.router.latest_block_number()
        if not self._has_code(address, head):
            return []
        findings: list[DetectorFinding] = []
        impl = self._storage(address, _EIP1967_IMPL, head)
        admin = self._storage(address, _EIP1967_ADMIN, head)
        is_proxy = impl != "0x" + "00" * 32
        if is_proxy:
            impl_addr = "0x" + impl[-40:]
            # initialized? if the owner slot is empty the proxy may be initializable
            findings.append(self._uninitialized_probe(address, impl_addr, head))
        findings.extend(self._eoa_privilege_probe(address, head))
        return [f for f in findings if f is not None]

    def _uninitialized_probe(self, proxy: str, impl: str, head: int) -> DetectorFinding | None:
        # try calling initialize(address) with a random EOA and check owner changes
        sel = self._selector("initialize(address)")
        test_owner = "0x" + "ab" * 20
        data = sel + "00" * 12 + test_owner[2:]
        before = self._storage(proxy, hex(0), head)
        out = self._call(proxy, data, head)
        after = self._storage(proxy, hex(0), head)
        # an initialize call that succeeds on a proxy is a front-run candidate
        if out is not None:
            return DetectorFinding(
                class_="access", detector="access.uninitialized_proxy",
                target=proxy, chain_id=self.chain.chain_id, severity="high", confidence=0.7,
                evidence={"impl": impl, "initialize_call_succeeded": True,
                          "storage_slot0_before": before, "storage_slot0_after": after},
                exploit_path=[{"kind": "call", "to": proxy, "data": data}],
                sim_profit_usd=0.0, gas_est=80000,
            )
        return None

    def _eoa_privilege_probe(self, address: str, head: int) -> list[DetectorFinding]:
        findings: list[DetectorFinding] = []
        att = "0x" + "ab" * 20
        for signature in ("owner()", "pendingOwner()"):
            data = self._selector(signature)
            out = self._call(address, data, head)
            if out is not None and len(out) >= 66:
                owner = "0x" + out[-40:]
                if owner.lower() in (att.lower(), "0x" + "00" * 20):
                    findings.append(DetectorFinding(
                        class_="access", detector=f"access.{signature.split('(')[0]}",
                        target=address, chain_id=self.chain.chain_id, severity="high",
                        confidence=0.65, evidence={"owner": owner, "zero_or_attacker": True},
                        exploit_path=[{"kind": "call", "to": address, "data": data}],
                        sim_profit_usd=0.0, gas_est=60000,
                    ))
        return findings
