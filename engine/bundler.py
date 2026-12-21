"""Submission layer: Flashbots bundle, MEV-share, private RPC, public fallback.

ST-1: private submission only. A fire is refused unless a relay bundle, a
non-gossiping private RPC, or an explicit ``--public`` flag is supplied.
"""
from __future__ import annotations

import json
import time
from typing import Any

import httpx

from engine.errors import BroadcastBlocked, RpcError, StealthViolation
from engine.logging import log_event
from engine.rpc.router import RpcRouter

import logging

_log = logging.getLogger(__name__)


class Bundler:
    def __init__(self, router: RpcRouter, constants: dict, *, relay_url: str | None = None,
                 timeout_s: float | None = None):
        self.router = router
        self.constants = constants
        self.chain = router.chain
        self.relay_url = relay_url or self.chain.bundler.get("relay", "")
        self.timeout_s = timeout_s if timeout_s is not None else float(constants["tx"]["tx_timeout_s"])

    # ---- Flashbots relay JSON-RPC ----
    def relay_call(self, method: str, params: list[Any], *, auth: tuple[str, str] | None = None) -> Any:
        if not self.relay_url:
            raise BroadcastBlocked(f"{self.chain.name}: no relay configured")
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        headers = {"content-type": "application/json"}
        if auth:
            headers["X-Flashbots-Signature"] = f"{auth[0]}:{auth[1]}"
        try:
            resp = httpx.post(self.relay_url, json=payload, headers=headers, timeout=self.timeout_s)
        except httpx.HTTPError as exc:
            raise RpcError(f"relay transport error: {exc}", code="relay_transport") from exc
        try:
            body = resp.json()
        except ValueError as exc:
            raise RpcError(f"relay non-JSON response: {resp.text[:200]}", code="relay_bad_json") from exc
        if body.get("error"):
            err = body["error"]
            raise RpcError(f"relay error: {err.get('message', err) if isinstance(err, dict) else err}",
                           code="relay_error")
        return body.get("result")

    def send_bundle(self, signed_txs: list[str], target_block: int) -> dict:
        """Submit an atomic bundle targeting ``target_block``."""
        result = self.relay_call("eth_sendBundle", [{
            "txs": signed_txs,
            "blockNumber": hex(target_block),
            "minTimestamp": 0,
            "maxTimestamp": 0,
            "revertingTxHashes": [],
        }])
        return {"target_block": target_block, "relay_result": result}

    def simulate_bundle(self, signed_txs: list[str], target_block: int) -> dict:
        return self.relay_call("eth_callBundle", [{
            "txs": signed_txs, "blockNumber": hex(target_block), "stateBlockNumber": "latest",
        }]) or {}

    def wait_bundle_inclusion(self, bundle_hash: str, target_block: int, timeout_s: float | None = None) -> dict:
        deadline = time.time() + (timeout_s if timeout_s is not None else self.timeout_s)
        last = {}
        while time.time() < deadline:
            try:
                status = self.relay_call("flashbots_getBundleStatsV2", [bundle_hash])
                last = status or {}
                if isinstance(status, dict) and int(status.get("blockNumber", 0) or 0) >= target_block and \
                        status.get("isSimulated") is not None:
                    return status
            except RpcError:
                last = {}
            if self.router.latest_block_number() > target_block:
                break
            time.sleep(1.0)
        return last

    # ---- private RPC / public ----
    def submit_private_rpc(self, raw_tx: str) -> str:
        private = self.router.private_endpoints()
        if not private:
            raise StealthViolation(
                f"{self.chain.name}: no non-gossiping private RPC configured (ST-1)",
                details={"chain": self.chain.name},
            )
        last_exc: Exception | None = None
        for endpoint in private:
            try:
                result = self.router._call_endpoint(endpoint, "eth_sendRawTransaction", [raw_tx])
                return str(result)
            except Exception as exc:
                last_exc = exc
        raise RpcError(f"private submission failed: {last_exc}")

    def submit_public(self, raw_tx: str) -> str:
        return self.router.send_raw_transaction(raw_tx, public=True)

    def submit(self, raw_tx: str, *, public: bool = False) -> tuple[str, str]:
        """Submit a single raw tx by the safest available channel.

        Returns (tx_hash, channel). With ``public=False`` the function refuses
        to touch the public mempool.
        """
        if public:
            return self.submit_public(raw_tx), "public"
        if self.chain.private_rpc:
            return self.submit_private_rpc(raw_tx), "private_rpc"
        raise StealthViolation(
            f"{self.chain.name}: no private submission channel (ST-1); pass --public to override",
            details={"chain": self.chain.name},
        )

    def stealth_channel(self) -> str:
        if self.relay_url:
            return "relay"
        if self.chain.private_rpc:
            return "private_rpc"
        return "none"
