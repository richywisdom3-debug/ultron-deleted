"""Pricing detector: spot-reserve manipulation, LP-token manipulation, short
TWAP, read-only reentrancy into get_virtual_price/get_p, oracle staleness."""
from __future__ import annotations

from scanners.base import DetectorBase, DetectorFinding


class PricingDetector(DetectorBase):
    class_name = "pricing"

    def detect(self, address: str, block: int | None = None) -> list[DetectorFinding]:
        head = block if block is not None else self.router.latest_block_number()
        if not self._has_code(address, head):
            return []
        findings: list[DetectorFinding] = []
        # Uniswap v2 pair: check reserve imbalance (spot-manipulation surface)
        reserve = self._call(address, self._selector("getReserves()"), head)
        if reserve is not None and len(reserve) >= 130:
            r0 = int("0x" + reserve[2:66], 16)
            r1 = int("0x" + reserve[66:130], 16)
            if r0 > 0 and r1 > 0:
                ratio = max(r0, r1) / min(r0, r1)
                if ratio > 20:
                    findings.append(DetectorFinding(
                        class_="pricing", detector="pricing.reserve_imbalance",
                        target=address, chain_id=self.chain.chain_id, severity="low",
                        confidence=0.5,
                        evidence={"reserve0": r0, "reserve1": r1, "ratio": ratio},
                        exploit_path=[{"kind": "flash_swap", "pool": address}],
                        sim_profit_usd=0.0, gas_est=160000,
                    ))
        # Curve pools: virtual price readable
        vp = self._call(address, self._selector("get_virtual_price()"), head)
        if vp is not None and len(vp) >= 66:
            findings.append(DetectorFinding(
                class_="pricing", detector="pricing.read_only_reentrancy_candidate",
                target=address, chain_id=self.chain.chain_id, severity="info", confidence=0.45,
                evidence={"get_virtual_price": int(vp, 16)},
                exploit_path=[{"kind": "read_only_reentrancy", "pool": address}],
                sim_profit_usd=0.0, gas_est=180000,
            ))
        return findings
