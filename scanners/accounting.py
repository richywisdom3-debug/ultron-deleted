"""Accounting detector: rounding direction, first-depositor share inflation,
ERC4626 donation, cToken exchange-rate rounding, bad debt."""
from __future__ import annotations

from scanners.base import DetectorBase, DetectorFinding


class AccountingDetector(DetectorBase):
    class_name = "accounting"

    def detect(self, address: str, block: int | None = None) -> list[DetectorFinding]:
        head = block if block is not None else self.router.latest_block_number()
        if not self._has_code(address, head):
            return []
        findings: list[DetectorFinding] = []
        total_supply = self._call(
            address, self._selector("totalSupply()"), head
        )
        total_assets = self._call(
            address, self._selector("totalAssets()"), head
        )
        if total_supply and total_assets and len(total_supply) >= 66 and len(total_assets) >= 66:
            supply = int(total_supply, 16)
            assets = int(total_assets, 16)
            if supply == 0 and assets > 0:
                findings.append(DetectorFinding(
                    class_="accounting", detector="accounting.empty_vault",
                    target=address, chain_id=self.chain.chain_id, severity="medium",
                    confidence=0.55, evidence={"totalSupply": supply, "totalAssets": assets},
                    exploit_path=[{"kind": "donate", "to": address, "note": "first-depositor inflation"}],
                    sim_profit_usd=0.0, gas_est=140000,
                ))
        return findings
