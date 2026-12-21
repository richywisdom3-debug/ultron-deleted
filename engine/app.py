"""Application context: wires the engine services for a chain.

One object per chain that the API and CLI both use. Everything is built from
``data/`` and the state store — no hidden globals.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any

from drainer.approvals import ApprovalsSweep
from drainer.assets import AssetDiscovery
from drainer.relay import RelayExecutor
from drainer.routes.registry import RouteRegistry
from drainer.session import SessionManager
from engine.bundler import Bundler
from engine.config import RuntimeConfig, load_runtime_config
from engine.data import DataRepository
from engine.funding import FundService
from engine.nonce import NonceManager
from engine.price import PriceEngine
from engine.profit import Ledger
from engine.rpc.router import RouterPool
from engine.stealth import StealthLayer
from engine.tx import TxBuilder
from state.db import Store
from state.keystore import Keystore


@dataclass
class ChainContext:
    chain: Any
    router: Any
    tx: TxBuilder
    nonce: NonceManager
    bundler: Bundler
    prices: PriceEngine
    ledger: Ledger
    stealth: StealthLayer
    discovery: AssetDiscovery
    approvals: ApprovalsSweep
    routes: RouteRegistry
    sessions: SessionManager
    relay: RelayExecutor
    funder: FundService
    signals: Any = None


class UltronApp:
    def __init__(self, runtime: RuntimeConfig | None = None, store: Store | None = None,
                 keystore: Keystore | None = None):
        self.runtime = runtime or load_runtime_config()
        self.runtime.ensure()
        self.repo = DataRepository(self.runtime)
        self.store = store or Store(runtime=self.runtime)
        self.keystore = keystore or Keystore(runtime=self.runtime)
        self.pool = RouterPool(self.repo)
        self._contexts: dict[int, ChainContext] = {}
        self.signals = SignalBus()

    def chain(self, chain: str | int) -> ChainContext:
        cfg = self.repo.chain(chain)
        cid = cfg.chain_id
        if cid not in self._contexts:
            router = self.pool.for_chain(cid)
            constants = self.repo.constants
            tx = TxBuilder(router, constants)
            nonce = NonceManager(router, self.store)
            bundler = Bundler(router, constants)
            prices = PriceEngine(self.repo, router, self.store)
            ledger = Ledger(prices)
            stealth = StealthLayer(constants, self.store)
            discovery = AssetDiscovery(self.repo, router, self.store, prices)
            approvals = ApprovalsSweep(self.repo, router, self.store, self._operator_address(), prices)
            routes = RouteRegistry(self.repo, cfg, self.store)
            sessions = SessionManager(self.repo, cfg, router, self.store, discovery, routes,
                                      self._operator_address(), prices)
            relay = RelayExecutor(self.repo, cfg, router, routes, tx, nonce, bundler,
                                  signer_label="op", keystore=self.keystore, ledger=ledger)
            funder = FundService(self.repo, router, tx, nonce, bundler, self.store, self.keystore)
            self._contexts[cid] = ChainContext(
                chain=cfg, router=router, tx=tx, nonce=nonce, bundler=bundler, prices=prices,
                ledger=ledger, stealth=stealth, discovery=discovery, approvals=approvals,
                routes=routes, sessions=sessions, relay=relay, funder=funder, signals=self.signals,
            )
        return self._contexts[cid]

    def chain_by_session(self, session_id: str) -> "ChainContext":
        row = self.store.get_session(session_id)
        if row is None:
            raise KeyError(f"session {session_id} not found")
        return self.chain(row["chain_id"])

    def _operator_address(self) -> str:
        for k in self.keystore.list_keys():
            if k.get("label") == "op":
                return str(k["address"])
        env = os.environ.get("ULTRON_OPERATOR", "").strip()
        if env:
            return env
        return "0x" + "00" * 20

    def close(self) -> None:
        self.pool.close()


class SignalBus:
    """In-process event bus for WebSocket + CLI event streaming."""

    def __init__(self) -> None:
        self._subs: list[Any] = []
        self._history: list[dict] = []

    def subscribe(self, callback: Any) -> None:
        self._subs.append(callback)

    def publish(self, event: str, **fields: Any) -> None:
        payload = {"event": event, "ts": time.time(), **fields}
        self._history.append(payload)
        if len(self._history) > 5000:
            self._history = self._history[-2000:]
        for cb in list(self._subs):
            try:
                cb(payload)
            except Exception:
                continue

    def history(self, since: float | None = None) -> list[dict]:
        if since is None:
            return list(self._history)
        return [e for e in self._history if e["ts"] >= since]
