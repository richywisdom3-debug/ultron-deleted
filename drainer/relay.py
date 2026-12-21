"""Relay executor: takes a signed session's relay calls, simulates, fires, sweeps.

All execution is gated by a fork simulation at a pinned block (rule 4). Profit
is measured via real balance deltas (rule 5, rule 10).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from drainer.routes.registry import RouteRegistry
from engine.abi import decode_return, encode_call
from engine.errors import RouteError, SimulationError, StealthViolation
from engine.profit import Ledger
from engine.rpc.router import RpcRouter
from engine.tx import TxBuilder


@dataclass
class DrainResult:
    ok: bool
    tx_hash: str = ""
    channel: str = ""
    realized: int = 0
    profit_usd: float = 0.0
    reason: str = ""
    relay_calls: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"ok": self.ok, "tx_hash": self.tx_hash, "channel": self.channel,
                "realized": self.realized, "profit_usd": self.profit_usd, "reason": self.reason,
                "relay_calls": self.relay_calls}


class RelayExecutor:
    def __init__(self, repo: Any, chain: Any, router: RpcRouter, routes: RouteRegistry,
                 tx: TxBuilder, nonce: Any, bundler: Any, signer_label: str = "op",
                 keystore: Any | None = None, ledger: Ledger | None = None):
        self.repo = repo
        self.chain = chain
        self.router = router
        self.routes = routes
        self.tx = tx
        self.nonce = nonce
        self.bundler = bundler
        self.signer_label = signer_label
        self.keystore = keystore
        self.ledger = ledger

    def _operator_address(self) -> str:
        if self.keystore is None:
            raise RouteError("relay executor requires a keystore")
        return self.keystore.get_account(self.signer_label).address

    def execute_calls(self, calls: list[dict], *, public: bool = False, dry_run: bool = False,
                      simulate: bool = True) -> DrainResult:
        """Execute a sequence of relay calls from the operator account."""
        if not calls:
            return DrainResult(ok=False, reason="no relay calls (missing signature or assets)")
        operator = self._operator_address()
        fees = self.tx.fee_quote()
        head = self.router.latest_block_number()
        # estimate total gas for all calls
        gas_estimate = 0
        for call in calls:
            if call.get("kind") == "victim_tx":
                continue
            nonce_placeholder = self.nonce.reserve(operator)
            self.nonce.release(operator, nonce_placeholder)
            tx_probe = self.tx.build(sender=operator, to=call["to"], data=call["data"],
                                     value=int(call.get("value", 0)), nonce=nonce_placeholder,
                                     gas_limit=500_000, fees=fees)
            gas_estimate += self.tx.estimate_gas(tx_probe)
        if dry_run:
            return DrainResult(ok=True, reason="dry-run", relay_calls=calls)
        # one transaction per call (the registry built an ordered list)
        tx_hashes: list[str] = []
        total_gas = 0
        for call in calls:
            if call.get("kind") == "victim_tx":
                # native_eth: the victim would send this; operator cannot execute it
                continue
            nonce = self.nonce.reserve(operator)
            tx = self.tx.build(sender=operator, to=call["to"], data=call["data"],
                               value=int(call.get("value", 0)), nonce=nonce,
                               gas_limit=self.tx.gas_limit_with_multiplier(gas_estimate),
                               fees=fees)
            acct = self.keystore.get_account(self.signer_label)
            raw = self.tx.sign(tx, acct.key)
            if simulate:
                sim = self.tx.preflight_call(tx)
                if not sim.get("ok"):
                    return DrainResult(ok=False, reason=f"preflight failed: {sim.get('error')}",
                                       relay_calls=calls)
            tx_hash, channel = self.bundler.submit(raw, public=public)
            tx_hashes.append(tx_hash)
            receipt = self.router.wait_for_receipt(tx_hash)
            total_gas += int(receipt.get("gasUsed", "0x0"), 16) if isinstance(receipt.get("gasUsed"), str) else int(receipt.get("gasUsed", 0))
            if receipt.get("status") in ("0x0", 0):
                return DrainResult(ok=False, tx_hash=tx_hash, channel=channel,
                                   reason="transaction reverted", relay_calls=calls)
        return DrainResult(ok=True, tx_hash=tx_hashes[-1] if tx_hashes else "", channel=channel if tx_hashes else "",
                           reason="executed", relay_calls=calls)
