"""Nonce manager: one lock per (chain, sender), gap repair, RBF same-nonce.

The manager stores the highest locally assigned nonce in SQLite through the
State Store, always reconciles against the chain's ``pending`` count, and
supports replacement-by-fee that reuses the same nonce.
"""
from __future__ import annotations

import threading
import time
from typing import Any

from engine.errors import StateError
from engine.rpc.router import RpcRouter

_LOCKS: dict[tuple[int, str], threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _lock_for(chain_id: int, address: str) -> threading.Lock:
    key = (chain_id, address.lower())
    with _LOCKS_GUARD:
        if key not in _LOCKS:
            _LOCKS[key] = threading.Lock()
        return _LOCKS[key]


class NonceManager:
    def __init__(self, router: RpcRouter, store: Any):
        self.router = router
        self.store = store
        self.chain_id = router.chain.chain_id

    def _chain_nonce(self, address: str) -> tuple[int, int]:
        latest = self.router.get_transaction_count(address, block="latest")
        pending = self.router.get_transaction_count(address, block="pending")
        return latest, pending

    def _reconcile(self, address: str) -> int:
        """Return the next usable nonce after reconciling local state with chain."""
        latest, pending = self._chain_nonce(address)
        local = self.store.get_nonce(self.chain_id, address)
        # trust pending count when it is ahead of local; chain is authoritative
        nxt = max(pending, latest)
        if local is not None and local > nxt and local - nxt <= 256:
            # local ahead means we reserved nonces for in-flight txs: keep from local
            nxt = local
        self.store.set_nonce(self.chain_id, address, nxt)
        return nxt

    def reserve(self, address: str) -> int:
        """Atomically reserve the next nonce for (chain, sender)."""
        lock = _lock_for(self.chain_id, address)
        with lock:
            nonce = self._reconcile(address)
            self.store.set_nonce(self.chain_id, address, nonce + 1)
            return nonce

    def release(self, address: str, nonce: int) -> None:
        """Return a reserved nonce that was never broadcast (best-effort)."""
        lock = _lock_for(self.chain_id, address)
        with lock:
            local = self.store.get_nonce(self.chain_id, address)
            if local is not None and local == nonce + 1:
                self.store.set_nonce(self.chain_id, address, nonce)

    def replace(self, address: str, nonce: int) -> int:
        """RBF bump: returns a new priority fee bump percentage for the same nonce."""
        return int(self.router.constants["tx"]["rbf_bump_pct"])

    def gap_check(self, address: str) -> dict:
        latest, pending = self._chain_nonce(address)
        local = self.store.get_nonce(self.chain_id, address)
        gap = pending - latest
        return {"latest": latest, "pending": pending, "local": local, "in_flight": gap,
                "stuck": gap > 0 and local is not None and latest < pending and local <= pending}

    def wait_nonce_clear(self, address: str, timeout_s: float = 60.0) -> bool:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            latest, pending = self._chain_nonce(address)
            if pending <= latest:
                return True
            time.sleep(0.5)
        return False
