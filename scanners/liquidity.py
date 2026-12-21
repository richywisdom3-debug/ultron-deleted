"""Liquidity detector: flash-loanable depth vs TVL, single-sided drains."""
from __future__ import annotations

from scanners.base import DetectorBase, DetectorFinding


class LiquidityDetector(DetectorBase):
    class_name = "liquidity"

    def detect(self, address: str, block: int | None = None) -> list[DetectorFinding]:
        head = block if block is not None else self.router.latest_block_number()
        if not self._has_code(address, head):
            return []
        findings: list[DetectorFinding] = []
        # pool liquidity surface: token0/token1/getReserves
        token0 = self._call(address, self._selector("token0()"), head)
        token1 = self._call(address, self._selector("token1()"), head)
        reserve = self._call(address, self._selector("getReserves()"), head)
        if token0 and token1 and reserve and len(reserve) >= 130:
            r0 = int("0x" + reserve[2:66], 16)
            r1 = int("0x" + reserve[66:130], 16)
            if r0 > 0 or r1 > 0:
                findings.append(DetectorFinding(
                    class_="liquidity", detector="liquidity.pool_depth",
                    target=address, chain_id=self.chain.chain_id, severity="info",
                    confidence=0.5, evidence={"token0": "0x" + token0[-40:], "token1": "0x" + token1[-40:],
                                              "reserve0": r0, "reserve1": r1},
                    exploit_path=[{"kind": "flash_drain", "pool": address}],
                    sim_profit_usd=0.0, gas_est=200000,
                ))
        return findings
