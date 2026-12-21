"""P&L ledger: balance-delta accounting in USD at the execution block.

Profit is always the measured wallet balance delta in the target asset after
gas + bribe + tip, priced by the PriceEngine. Nothing here trusts calldata
amounts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engine.price import PriceEngine


@dataclass
class PnL:
    asset: str
    decimals: int
    delta_raw: int
    gas_cost_wei: int
    bribe_wei: int
    tip_wei: int
    price_usd: float
    source: str

    @property
    def gas_usd(self) -> float:
        return (self.gas_cost_wei / 1e18) * self.price_usd

    @property
    def bribe_usd(self) -> float:
        return (self.bribe_wei / 1e18) * self.price_usd

    @property
    def tip_usd(self) -> float:
        return (self.tip_wei / 1e18) * self.price_usd

    @property
    def gross_usd(self) -> float:
        return (self.delta_raw / (10 ** self.decimals)) * self.price_usd

    @property
    def net_usd(self) -> float:
        return self.gross_usd - self.gas_usd - self.bribe_usd - self.tip_usd

    def as_dict(self) -> dict:
        return {
            "asset": self.asset, "delta_raw": self.delta_raw, "decimals": self.decimals,
            "gross_usd": self.gross_usd, "gas_cost_wei": self.gas_cost_wei,
            "bribe_wei": self.bribe_wei, "tip_wei": self.tip_wei,
            "gas_usd": self.gas_usd, "bribe_usd": self.bribe_usd, "tip_usd": self.tip_usd,
            "net_usd": self.net_usd, "price_usd": self.price_usd, "price_source": self.source,
        }


class Ledger:
    def __init__(self, price_engine: PriceEngine):
        self.prices = price_engine

    def balance_of(self, rpc: Any, token: str, wallet: str, block: int | str | None = None) -> int:
        from engine.abi import decode_return, encode_call
        data = "0x" + encode_call(
            self.prices.repo.abi("ERC20"), "balanceOf", [wallet]
        ).hex()
        raw = rpc.eth_call(token, data, block=block)
        return int(decode_return(self.prices.repo.abi("ERC20"), "balanceOf",
                                 bytes.fromhex(raw[2:]))[0])

    def native_balance(self, rpc: Any, wallet: str, block: int | str | None = None) -> int:
        return rpc.get_balance(wallet, block=block)

    def measure(self, *, token: str | None, symbol: str, decimals: int, wallet: str,
                before: int, after: int, gas_used: int, effective_gas_price: int,
                fees: dict | None = None, bribe_wei: int = 0, tip_wei: int = 0) -> PnL:
        delta = after - before
        gas_cost = gas_used * effective_gas_price
        asset = token or self.prices.chain.wrapped_native
        quote = self.prices.usd(asset, decimals, symbol)
        return PnL(asset=symbol, decimals=decimals, delta_raw=delta, gas_cost_wei=gas_cost,
                   bribe_wei=bribe_wei, tip_wei=tip_wei, price_usd=quote.price_usd, source=quote.source)

    def check_thresholds(self, pnl: PnL, *, min_profit_usd: float | None = None,
                         min_profit_pct: float | None = None, flashloan_size_usd: float | None = None) -> tuple[bool, str]:
        profit_cfg = self.prices.constants["profit"]
        min_usd = float(min_profit_usd if min_profit_usd is not None else profit_cfg["min_profit_usd_default"])
        if pnl.net_usd < min_usd:
            return False, f"net profit ${pnl.net_usd:.2f} < min ${min_usd:.2f}"
        if min_profit_pct is not None and flashloan_size_usd and flashloan_size_usd > 0:
            pct = (pnl.net_usd / flashloan_size_usd) * 100.0
            if pct < float(min_profit_pct):
                return False, f"net profit {pct:.2f}% < min {min_profit_pct}%"
        return True, "ok"

    def sweep_plan(self, pnl: PnL, cold_address: str, *, min_usd: float | None = None) -> dict:
        threshold = float(min_usd if min_usd is not None else self.prices.constants["profit"]["sweep_min_usd"])
        return {
            "sweep": pnl.net_usd >= threshold,
            "destination": cold_address,
            "amount_raw": max(0, pnl.delta_raw),
            "threshold_usd": threshold,
            "reason": "below sweep threshold" if pnl.net_usd < threshold else "sweep required",
        }

    def record(self, store: Any, op_id: str, pnl: PnL) -> None:
        store.transition_op(op_id, ("submitted", "confirmed", "simulated"), "confirmed",
                            profit_usd=pnl.net_usd, cost_usd=pnl.gas_usd + pnl.bribe_usd + pnl.tip_usd,
                            reason="pnl recorded")
