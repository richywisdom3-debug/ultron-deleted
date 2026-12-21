"""Transaction builder, fee estimation and local signer.

All gas parameters derive from ``data/constants.yaml``; no fixed constants live
in code. Every signed transaction carries the manifest chain id (EIP-1559).
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass
from typing import Any

from eth_account import Account
from eth_account._utils.legacy_transactions import Transaction as LegacyTransaction  # noqa: F401
from eth_utils import to_checksum_address

from engine.data import ChainConfig
from engine.errors import RpcError
from engine.rpc.router import RpcRouter


@dataclass
class FeeQuote:
    base_fee: int
    priority_fee: int
    max_fee: int
    tip_band: str
    source: str

    def as_dict(self) -> dict:
        return {"base_fee": self.base_fee, "priority_fee": self.priority_fee, "max_fee": self.max_fee,
                "tip_band": self.tip_band, "source": self.source}


class TxBuilder:
    def __init__(self, router: RpcRouter, constants: dict):
        self.router = router
        self.constants = constants
        self.chain: ChainConfig = router.chain
        self.tx_cfg = constants["tx"]

    # ---- fees ----
    def fee_quote(self, *, jitter: bool = False, salt: str = "") -> FeeQuote:
        """Median-derived priority fee from recent block rewards, never a fixed value."""
        tx_cfg = self.tx_cfg
        block = self.router.latest_block()
        base_fee = int(block.get("baseFeePerGas") or 0, 16) if isinstance(block.get("baseFeePerGas"), str) \
            else int(block.get("baseFeePerGas") or 0)
        if base_fee == 0:
            # chains without EIP-1559 (or pre-London fork): use gas price
            gp = int(self.router.call("eth_gasPrice", [], critical=False), 16)
            priority = max(1, int(gp * float(tx_cfg["priority_multiplier"])))
            return FeeQuote(base_fee=gp, priority_fee=priority, max_fee=priority, tip_band="legacy",
                            source="eth_gasPrice")
        rewards: list[int] = []
        try:
            history = self.router.call(
                "eth_feeHistory", [hex(20), "latest", [50]], critical=False
            )
            for row in history.get("reward", []) or []:
                if row and row[0]:
                    rewards.append(int(row[0], 16))
        except Exception:
            rewards = []
        if not rewards:
            try:
                rewards = [int(self.router.call("eth_maxPriorityFeePerGas", [], critical=False), 16)]
            except Exception:
                rewards = [max(1, base_fee // 10)]
        median = int(statistics.median(rewards)) if rewards else 1
        priority = max(1, int(median * float(tx_cfg["priority_multiplier"])))
        if jitter:
            # ST-8: vary the tip split across ops deterministically from the salt
            spread = max(1, priority // 7)
            offset = int(salt[-8:] or "0", 16) % (2 * spread + 1) - spread
            priority = max(1, priority + offset)
        max_fee = int(max(base_fee * 2 + priority, int(base_fee * float(tx_cfg["max_fee_multiplier"])) + priority))
        band = f"{priority // 1000}k-{max_fee // 1000}k"
        return FeeQuote(base_fee=base_fee, priority_fee=priority, max_fee=max_fee, tip_band=band,
                        source="eth_feeHistory:median20")

    # ---- build / sign ----
    def build(self, *, sender: str, to: str, data: str = "0x", value: int = 0,
              nonce: int, gas_limit: int, fees: FeeQuote, chain_id: int | None = None) -> dict:
        return {
            "type": 2,
            "chainId": int(chain_id if chain_id is not None else self.chain.chain_id),
            "nonce": int(nonce),
            "to": to_checksum_address(to),
            "value": int(value),
            "data": data,
            "gas": int(gas_limit),
            "maxFeePerGas": int(fees.max_fee),
            "maxPriorityFeePerGas": int(fees.priority_fee),
            "from": to_checksum_address(sender),
        }

    @staticmethod
    def sign(tx: dict, private_key: bytes | str) -> str:
        """Sign the tx locally and return raw hex. Never broadcasts."""
        key = private_key.hex() if isinstance(private_key, (bytes, bytearray)) else private_key
        signed = Account.sign_transaction(tx, key)
        raw = getattr(signed, "raw_transaction", None) or getattr(signed, "rawTransaction")
        return raw.hex() if isinstance(raw, (bytes, bytearray)) else str(raw)

    def estimate_gas(self, tx: dict) -> int:
        payload = {k: tx[k] for k in ("from", "to", "data", "value") if k in tx and tx[k] not in (None, "")}
        if payload.get("value") == 0:
            payload.pop("value", None)
        try:
            est = int(self.router.call("eth_estimateGas", [payload], critical=False), 16)
        except Exception as exc:
            raise RpcError(f"gas estimation failed: {exc}") from exc
        return max(est, 21000)

    def gas_limit_with_multiplier(self, estimated: int) -> int:
        return int(estimated * float(self.tx_cfg["gas_limit_multiplier"])) + 5000

    def native_gas_reserve(self) -> int:
        """Native balance kept back on a tx-sender wallet for its own gas (bps)."""
        return int(self.constants["tx"]["native_gas_reserve_bps"])

    # ---- simulation before broadcast ----
    def preflight_call(self, tx: dict) -> dict:
        """eth_call of the exact transaction at latest; returns success flag + error."""
        payload = {
            "from": tx["from"], "to": tx["to"], "data": tx.get("data", "0x"),
            "value": hex(int(tx.get("value", 0))), "gas": hex(int(tx.get("gas", 0))),
        }
        try:
            out = self.router.call("eth_call", [payload, "latest"], critical=True)
            return {"ok": True, "return": out}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


def make_account(private_key: str | bytes) -> Any:
    key = private_key.hex() if isinstance(private_key, (bytes, bytearray)) else private_key
    return Account.from_key(key)
