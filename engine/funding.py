"""Funding: send native gas from a cold wallet to a fresh operational EOA.

The funding address must differ from the sweep destination (ST-3/T14). Every
funding tx is recorded so the op identity can reference it as ``funding_tx``.
"""
from __future__ import annotations

from typing import Any

from engine.data import DataRepository
from engine.errors import BroadcastBlocked, DataError, StateError
from engine.nonce import NonceManager
from engine.rpc.router import RpcRouter
from engine.tx import TxBuilder


class FundService:
    def __init__(self, repo: DataRepository, router: RpcRouter, tx_builder: TxBuilder,
                 nonce_manager: NonceManager, bundler: Any, store: Any, keystore: Any):
        self.repo = repo
        self.router = router
        self.chain = router.chain
        self.tx = tx_builder
        self.nonces = nonce_manager
        self.bundler = bundler
        self.store = store
        self.keystore = keystore

    def _cold_address(self, chain_id: int) -> str:
        cold = self.store.get_cold(chain_id)
        if not cold:
            raise DataError(f"no cold wallet registered for chain {chain_id}; run `ultronctl key cold set`")
        return cold[0]["address"]

    def register_cold(self, address: str, chain_id: int, label: str = "") -> dict:
        if not address.startswith("0x") or len(address) != 42:
            raise DataError(f"invalid cold wallet address {address!r}")
        self.store.set_cold(address, chain_id, label)
        return self.store.get_cold(chain_id)[0]

    def plan(self, eoa: str, chain_id: int, amount_wei: int) -> dict:
        cold = self._cold_address(chain_id)
        if cold.lower() == eoa.lower():
            raise StateError("funding address must differ from destination (ST-3)")
        return {"from": cold, "to": eoa, "value": amount_wei, "chain_id": chain_id}

    def fund(self, eoa: str, chain_id: int, amount_wei: int, *, label: str = "cold",
             dry_run: bool = False) -> dict:
        cold = self._cold_address(chain_id)
        if cold.lower() == eoa.lower():
            raise StateError("funding address must differ from destination (ST-3)")
        nonce = self.nonces.reserve(cold)
        fees = self.tx.fee_quote()
        tx = self.tx.build(sender=cold, to=eoa, data="0x", value=amount_wei,
                           nonce=nonce, gas_limit=21000, fees=fees)
        if dry_run:
            return {"dry_run": True, "tx": tx, "funding_hop": label}
        acct = self.keystore.get_account(label)
        raw = self.tx.sign(tx, acct.key)
        tx_hash, channel = self.bundler.submit(raw, public=True)
        return {"tx_hash": tx_hash, "channel": channel, "hop": label, "tx": tx}

    def record_funding(self, op_id: str, funding_tx: str, hop: str = "cold") -> None:
        row = self.store.get_identity(op_id)
        if row:
            self.store.execute(
                "UPDATE op_identity SET funding_tx=?, funding_hop=? WHERE op_id=?",
                (funding_tx, hop, op_id),
            )
