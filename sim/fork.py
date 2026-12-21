"""Ephemeral anvil fork runner.

Starts ``anvil --fork-url <rpc> --fork-block-number <n>`` on a free local port,
exposes helpers for impersonation, balance setting, state snapshots, raw calls
and debug traces, and tears the process down on exit (even on error).
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from typing import Any

import httpx

from engine.data import ChainConfig
from engine.errors import SimulationError


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def find_anvil(binary: str) -> str:
    path = shutil.which(binary)
    if path:
        return path
    home = os.path.expanduser("~")
    for cand in (
        os.path.join(home, ".foundry", "bin", binary),
        os.path.join(home, ".foundry", "bin", binary + ".exe"),
    ):
        if os.path.exists(cand):
            return cand
    raise SimulationError(f"anvil binary {binary!r} not found on PATH or ~/.foundry/bin")


class AnvilFork:
    def __init__(self, chain: ChainConfig, fork_url: str, block: int, *,
                 anvil_binary: str = "anvil", startup_timeout_s: float = 30.0):
        self.chain = chain
        self.fork_url = fork_url
        self.block = int(block)
        self.anvil_binary = find_anvil(anvil_binary)
        self.startup_timeout_s = startup_timeout_s
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self._proc: subprocess.Popen | None = None
        self._client = httpx.Client(timeout=20.0)
        self._req_id = 0

    # ---- lifecycle ----
    def start(self) -> "AnvilFork":
        args = [
            self.anvil_binary,
            "--fork-url", self.fork_url,
            "--fork-block-number", str(self.block),
            "--port", str(self.port),
            "--host", "127.0.0.1",
            "--chain-id", str(self.chain.chain_id),
            "--silent",
        ]
        self._proc = subprocess.Popen(
            args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        deadline = time.time() + self.startup_timeout_s
        while time.time() < deadline:
            if self._proc.poll() is not None:
                raise SimulationError(f"anvil exited early with code {self._proc.returncode}")
            try:
                if self.rpc("eth_chainId", []) == hex(self.chain.chain_id):
                    return self
            except Exception:
                time.sleep(0.2)
        self.stop()
        raise SimulationError(f"anvil did not become ready on port {self.port} within {self.startup_timeout_s}s")

    def stop(self) -> None:
        try:
            self._client.close()
        except Exception:
            self._proc = None
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    def __enter__(self) -> "AnvilFork":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()

    # ---- raw rpc ----
    def rpc(self, method: str, params: list[Any]) -> Any:
        self._req_id += 1
        body = {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params}
        resp = self._client.post(self.url, json=body)
        data = resp.json()
        if data.get("error"):
            err = data["error"]
            raise SimulationError(f"anvil {method} error: {err.get('message', err) if isinstance(err, dict) else err}")
        return data.get("result")

    # ---- helpers ----
    def reset(self, block: int | None = None) -> None:
        target = block if block is not None else self.block
        self.rpc("anvil_reset", [{"forking": {"jsonrpcUrl": self.fork_url, "blockNumber": target}}])

    def snapshot(self) -> str:
        return str(self.rpc("evm_snapshot", []))

    def revert(self, snap: str) -> bool:
        return bool(self.rpc("evm_revert", [snap]))

    def set_balance(self, address: str, wei: int) -> None:
        self.rpc("anvil_setBalance", [address, hex(int(wei))])

    def set_nonce(self, address: str, nonce: int) -> None:
        self.rpc("anvil_setNonce", [address, hex(int(nonce))])

    def impersonate(self, address: str) -> None:
        self.rpc("anvil_impersonateAccount", [address])

    def stop_impersonating(self, address: str) -> None:
        self.rpc("anvil_stopImpersonatingAccount", [address])

    def set_storage(self, address: str, slot: str | int, value: str | int) -> None:
        if isinstance(slot, int):
            slot_hex = "0x" + format(slot, "064x")
        else:
            raw = slot.removeprefix("0x")
            slot_hex = "0x" + raw.rjust(64, "0")
        if isinstance(value, int):
            val_hex = "0x" + format(value, "064x")
        else:
            val_hex = "0x" + value.removeprefix("0x").rjust(64, "0")
        self.rpc("anvil_setStorageAt", [address, slot_hex, val_hex])

    def mine(self, blocks: int = 1) -> None:
        self.rpc("anvil_mine", [hex(blocks)])

    def code(self, address: str) -> str:
        return str(self.rpc("eth_getCode", [address, "latest"]))

    def balance(self, address: str) -> int:
        return int(self.rpc("eth_getBalance", [address, "latest"]), 16)

    def call(self, to: str, data: str, *, from_address: str | None = None, value: int = 0,
             gas: int = 30_000_000) -> str:
        tx: dict[str, Any] = {"to": to, "data": data, "gas": hex(gas)}
        if from_address:
            tx["from"] = from_address
        if value:
            tx["value"] = hex(value)
        return str(self.rpc("eth_call", [tx, "latest"]))

    def send_impersonated(self, from_address: str, to: str, data: str = "0x",
                          value: int = 0, gas: int = 30_000_000) -> dict:
        self.impersonate(from_address)
        tx = {"from": from_address, "to": to, "data": data, "value": hex(value), "gas": hex(gas)}
        tx_hash = self.rpc("eth_sendTransaction", [tx])
        receipt = self.receipt(tx_hash)
        self.stop_impersonating(from_address)
        return receipt

    def receipt(self, tx_hash: str) -> dict:
        for _ in range(50):
            r = self.rpc("eth_getTransactionReceipt", [tx_hash])
            if r:
                return r
            time.sleep(0.1)
        raise SimulationError(f"impersonated tx {tx_hash} not mined")

    def trace_call(self, to: str, data: str, *, from_address: str | None = None,
                   value: int = 0, gas: int = 30_000_000) -> dict:
        tx: dict[str, Any] = {"to": to, "data": data, "gas": hex(gas)}
        if from_address:
            tx["from"] = from_address
        if value:
            tx["value"] = hex(value)
        return self.rpc("debug_traceCall", [tx, "latest", {"tracer": "callTracer"}])

    def eth_call_raw(self, method: str, params: list[Any]) -> Any:
        return self.rpc(method, params)
