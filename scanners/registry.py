"""Detector registry and orchestration."""
from __future__ import annotations

from typing import Any

from scanners.access_control import AccessControlDetector
from scanners.accounting import AccountingDetector
from scanners.base import DetectorBase, DetectorFinding
from scanners.liquidity import LiquidityDetector
from scanners.pricing import PricingDetector
from scanners.reentrancy import ReentrancyDetector

DETECTORS: dict[str, type[DetectorBase]] = {
    "reentrancy": ReentrancyDetector,
    "access": AccessControlDetector,
    "access_control": AccessControlDetector,
    "accounting": AccountingDetector,
    "pricing": PricingDetector,
    "liquidity": LiquidityDetector,
}


def get_detector(name: str, repo: Any, router: Any) -> DetectorBase:
    if name == "all":
        return _AllDetectors(repo, router)
    cls = DETECTORS.get(name)
    if cls is None:
        raise ValueError(f"unknown detector class {name!r}")
    return cls(repo, router)


class _AllDetectors(DetectorBase):
    class_name = "all"

    def __init__(self, repo: Any, router: Any):
        super().__init__(repo, router)
        self._detectors = [cls(repo, router) for cls in
                           (ReentrancyDetector, AccessControlDetector, AccountingDetector,
                            PricingDetector, LiquidityDetector)]

    def detect(self, address: str, block: int | None = None) -> list[DetectorFinding]:
        out: list[DetectorFinding] = []
        for det in self._detectors:
            try:
                out.extend(det.detect(address, block))
            except Exception:
                continue
        return out
