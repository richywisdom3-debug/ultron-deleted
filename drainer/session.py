"""Drainer session manager: per-victim session lifecycle.

A session owns: the victim address, chain, route, discovered assets, the built
typed-data payload, the captured signature, permitted-signature deadline, and
status transitions (open -> payload -> signed -> fired -> swept | expired).
"""
from __future__ import annotations

import time
from typing import Any

from drainer.assets import AssetDiscovery
from drainer.routes.registry import RouteRegistry, RouteResult
from engine.errors import RouteError, StateError

_SESSION_ID_BYTES = 16


class SessionManager:
    def __init__(self, repo: Any, chain: Any, router: Any, store: Any,
                 discovery: AssetDiscovery, routes: RouteRegistry, operator: str,
                 price_engine: Any | None = None):
        self.repo = repo
        self.chain = chain
        self.router = router
        self.store = store
        self.discovery = discovery
        self.routes = routes
        self.operator = operator
        self.prices = price_engine
        self.idle_timeout = int(repo.constants["drain"]["session_idle_timeout_s"])

    def new(self, victim: str, chain_id: int, route: str, *, min_usd: float | None = None,
            discover: bool = True, assets: list[dict] | None = None,
            spender: str | None = None) -> dict:
        import secrets
        session_id = "0x" + secrets.token_hex(_SESSION_ID_BYTES)
        min_asset_usd = float(min_usd if min_usd is not None else self.repo.constants["drain"]["min_asset_usd"])
        if assets is None and discover:
            raw_assets = [a.as_dict() for a in self.discovery.discover(victim, min_usd=min_asset_usd)]
        else:
            raw_assets = assets or []
        spender_addr = spender or self.operator
        result = self.routes.build(route, victim, raw_assets, spender_addr)
        expires = time.time() + self.idle_timeout
        row = self.store.create_session(session_id, victim, chain_id, route, raw_assets,
                                        result.payload, expires)
        return self._decorate(row)

    def _decorate(self, row: dict) -> dict:
        row = dict(row)
        row["age_s"] = time.time() - row["created_at"]
        row["expired"] = row.get("expires_at") is not None and time.time() > row["expires_at"]
        return row

    def get(self, session_id: str) -> dict:
        row = self.store.get_session(session_id)
        if row is None:
            raise StateError(f"session {session_id} not found")
        return self._decorate(row)

    def refresh(self, session_id: str) -> dict:
        row = self.get(session_id)
        min_usd = float(self.repo.constants["drain"]["min_asset_usd"])
        assets = [a.as_dict() for a in self.discovery.discover(row["victim"], min_usd=min_usd)]
        row = self.store.update_session(session_id, assets=assets, expires_at=time.time() + self.idle_timeout)
        return self._decorate(row)

    def payload(self, session_id: str) -> dict:
        row = self.get(session_id)
        result = self.routes.build(row["route"], row["victim"], row["assets"], self.operator)
        row = self.store.update_session(session_id, payload=result.payload)
        return {"session": session_id, "payload": result.payload,
                "domain": result.payload.get("domain"), "primaryType": result.payload.get("primaryType")}

    def signature(self, session_id: str, signature: str) -> dict:
        row = self.get(session_id)
        if not signature.startswith("0x") or len(signature) not in (132, 130):
            raise RouteError("signature must be 65-byte hex")
        row = self.store.update_session(session_id, signature=signature, status="signed",
                                        expires_at=time.time() + self.idle_timeout)
        return self._decorate(row)

    def mark_fired(self, session_id: str, tx_hash: str, profit_usd: float | None = None) -> dict:
        fields = {"status": "fired", "tx_hash": tx_hash}
        if profit_usd is not None:
            fields["profit_usd"] = profit_usd
        row = self.store.update_session(session_id, **fields)
        return self._decorate(row)

    def mark_swept(self, session_id: str) -> dict:
        return self._decorate(self.store.update_session(session_id, status="swept"))

    def expire_stale(self) -> list[str]:
        stale = []
        for row in self.store.list_sessions():
            if row["status"] in ("open", "payload", "signed") and row.get("expires_at") and \
                    time.time() > row["expires_at"]:
                self.store.update_session(row["id"], status="expired")
                stale.append(row["id"])
        return stale
