"""Consensus JSON-RPC router with endpoint health, retries and block pinning."""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from engine.data import ChainConfig, DataRepository
from engine.errors import DivergentStateError, RpcError


@dataclass
class Endpoint:
    url: str
    private: bool = False
    latency_ms: float = 0.0
    successes: int = 0
    failures: int = 0
    cooldown_until: float = 0.0
    last_block: int | None = None
    last_error: str | None = None
    healthy: bool = True

    @property
    def score(self) -> float:
        penalty = self.failures * 500.0
        return self.latency_ms + penalty


class JsonRpcTransport:
    """HTTP JSON-RPC transport. Injectable for offline cassette tests."""

    def __init__(self, timeout_s: float, client: httpx.Client | None = None):
        self.timeout_s = timeout_s
        self._client = client or httpx.Client(timeout=timeout_s, follow_redirects=True)
        self._owns_client = client is None
        self._id_lock = threading.Lock()
        self._next_id = 1

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _request_id(self) -> int:
        with self._id_lock:
            value = self._next_id
            self._next_id += 1
            return value

    def call(self, url: str, method: str, params: list[Any]) -> Any:
        payload = {"jsonrpc": "2.0", "id": self._request_id(), "method": method, "params": params}
        try:
            response = self._client.post(url, json=payload, headers={"content-type": "application/json"})
        except httpx.HTTPError as exc:
            raise RpcError(f"transport failure for {url}: {exc}", code="rpc_transport") from exc
        if response.status_code >= 400:
            raise RpcError(
                f"HTTP {response.status_code} from {url}: {response.text[:200]}",
                code="rpc_http",
            )
        try:
            body = response.json()
        except ValueError as exc:
            raise RpcError(f"non-JSON response from {url}: {response.text[:200]}") from exc
        if not isinstance(body, dict):
            raise RpcError(f"malformed JSON-RPC response from {url}")
        if body.get("error"):
            err = body["error"]
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            code = err.get("code") if isinstance(err, dict) else None
            raise RpcError(f"RPC {method} error from {url}: {msg}", code=f"rpc_{code}")
        if "result" not in body:
            raise RpcError(f"JSON-RPC response from {url} lacks result")
        return body["result"]


@dataclass
class _RaceResult:
    url: str
    value: Any = None
    error: str | None = None
    latency_ms: float = 0.0


class RpcRouter:
    def __init__(
        self,
        chain: ChainConfig,
        constants: dict,
        transport: JsonRpcTransport | None = None,
        *,
        pool_size: int = 12,
        clock: Callable[[], float] | None = None,
    ):
        self.chain = chain
        self.constants = constants
        self.clock = clock or time.monotonic
        self._transport = transport or JsonRpcTransport(float(constants["rpc"]["timeout_s"]))
        self._owns_transport = transport is None
        self._endpoints: list[Endpoint] = [
            Endpoint(url=url, private=False) for url in chain.rpc_urls()
        ]
        self._private: list[Endpoint] = [
            Endpoint(url=url, private=True) for url in chain.private_urls()
        ]
        self._pool = ThreadPoolExecutor(max_workers=pool_size, thread_name_prefix=f"rpc-{chain.chain_id}")
        self._lock = threading.Lock()
        self._block_cache: tuple[float, int, dict] | None = None

    @property
    def endpoints(self) -> list[Endpoint]:
        return [*self._endpoints, *self._private]

    def close(self) -> None:
        self._pool.shutdown(wait=True, cancel_futures=True)
        if self._owns_transport:
            self._transport.close()

    def __enter__(self) -> "RpcRouter":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ---- endpoint accounting ----
    def _read_candidates(self) -> list[Endpoint]:
        now = self.clock()
        candidates = [*self._endpoints, *self._private]
        ready = [e for e in candidates if e.cooldown_until <= now]
        cooling = [e for e in candidates if e.cooldown_until > now]
        ready.sort(key=lambda e: e.score)
        cooling.sort(key=lambda e: e.cooldown_until)
        return ready + cooling

    def _mark_success(self, endpoint: Endpoint, latency_ms: float) -> None:
        with self._lock:
            endpoint.latency_ms = latency_ms if endpoint.latency_ms == 0 else (
                0.7 * endpoint.latency_ms + 0.3 * latency_ms
            )
            endpoint.successes += 1
            endpoint.healthy = True
            endpoint.last_error = None

    def _mark_failure(self, endpoint: Endpoint, error: str) -> None:
        with self._lock:
            endpoint.failures += 1
            endpoint.last_error = error
            endpoint.healthy = False
            endpoint.cooldown_until = self.clock() + min(30.0, 2.0 * endpoint.failures)

    def _call_once(self, endpoint: Endpoint, method: str, params: list[Any]) -> Any:
        started = time.perf_counter()
        try:
            result = self._transport.call(endpoint.url, method, params)
        except Exception as exc:
            self._mark_failure(endpoint, str(exc))
            raise
        self._mark_success(endpoint, (time.perf_counter() - started) * 1000.0)
        return result

    def _retryable(self, exc: Exception) -> bool:
        text = str(exc).lower()
        if any(token in text for token in (
            "transport", "http 429", "http 5", "timeout", "timed out", "connection",
            "temporarily", "rate limit", "rpc_-32005",
        )):
            return True
        return False

    def _call_endpoint(self, endpoint: Endpoint, method: str, params: list[Any]) -> Any:
        retries = int(self.constants["rpc"]["retries"])
        backoff = self.constants["rpc"]["backoff_ms"]
        last_exc: Exception | None = None
        for attempt in range(retries):
            try:
                return self._call_once(endpoint, method, params)
            except Exception as exc:
                last_exc = exc
                if attempt + 1 >= retries or not self._retryable(exc):
                    break
                time.sleep(float(backoff[attempt]) / 1000.0)
        assert last_exc is not None
        raise last_exc

    # ---- result normalization/comparison ----
    def _normalize(self, method: str, result: Any) -> Any:
        if method in ("eth_getBalance", "eth_getTransactionCount", "eth_blockNumber"):
            return int(result, 16) if isinstance(result, str) else result
        if method in ("eth_getCode", "eth_call", "eth_getStorageAt"):
            return result.lower() if isinstance(result, str) else result
        if method == "eth_getBlockByNumber":
            return result.get("hash", "").lower() if isinstance(result, dict) else result
        if method == "eth_getLogs" and isinstance(result, list):
            normalized = []
            for log in result:
                normalized.append({
                    "address": str(log.get("address", "")).lower(),
                    "topics": [str(t).lower() for t in log.get("topics", [])],
                    "data": str(log.get("data", "")).lower(),
                    "blockHash": str(log.get("blockHash", "")).lower(),
                    "blockNumber": int(log.get("blockNumber", "0x0"), 16) if isinstance(log.get("blockNumber"), str) else log.get("blockNumber"),
                    "transactionHash": str(log.get("transactionHash", "")).lower(),
                    "logIndex": int(log.get("logIndex", "0x0"), 16) if isinstance(log.get("logIndex"), str) else log.get("logIndex"),
                    "removed": bool(log.get("removed", False)),
                })
            normalized.sort(key=lambda x: (x["blockNumber"] or 0, x["logIndex"] or 0, x["transactionHash"]))
            return normalized
        if method == "eth_getTransactionReceipt" and isinstance(result, dict):
            return {
                "transactionHash": str(result.get("transactionHash", "")).lower(),
                "blockHash": str(result.get("blockHash", "")).lower(),
                "blockNumber": result.get("blockNumber"),
                "status": result.get("status"),
                "gasUsed": result.get("gasUsed"),
                "effectiveGasPrice": result.get("effectiveGasPrice"),
                "contractAddress": result.get("contractAddress"),
                "logs": self._normalize("eth_getLogs", result.get("logs", [])),
            }
        if method == "eth_chainId":
            return int(result, 16) if isinstance(result, str) else result
        return json.loads(json.dumps(result, sort_keys=True))

    def _canonical(self, value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    # ---- consensus primitives ----
    def _race(self, endpoints: list[Endpoint], method: str, params: list[Any]) -> list[_RaceResult]:
        results: list[_RaceResult] = []
        futures = {}
        for endpoint in endpoints:
            futures[self._pool.submit(self._call_endpoint, endpoint, method, params)] = endpoint
        for future in as_completed(futures):
            endpoint = futures[future]
            started = time.perf_counter()
            try:
                value = future.result()
                results.append(_RaceResult(endpoint.url, value, None, (time.perf_counter() - started) * 1000.0))
            except Exception as exc:
                results.append(_RaceResult(endpoint.url, None, str(exc), (time.perf_counter() - started) * 1000.0))
        return results

    def _consensus_result(self, method: str, results: list[_RaceResult]) -> Any:
        min_agree = int(self.constants["rpc"]["min_agree"])
        buckets: dict[str, tuple[Any, Any, list[str]]] = {}
        errors: list[tuple[str, str]] = []
        for item in results:
            if item.error is not None:
                errors.append((item.url, item.error))
                continue
            normalized = self._normalize(method, item.value)
            key = self._canonical(normalized)
            if key not in buckets:
                buckets[key] = (normalized, item.value, [])
            buckets[key][2].append(item.url)
        ranked = sorted(buckets.values(), key=lambda x: len(x[2]), reverse=True)
        if ranked and len(ranked[0][2]) >= min_agree:
            if len(ranked) > 1:
                raise DivergentStateError(
                    f"{method}: endpoints disagree",
                    details={
                        "method": method,
                        "agree": ranked[0][2],
                        "dissent": [urls for _, _, urls in ranked[1:]],
                        "errors": errors,
                    },
                )
            return ranked[0][1]
        if ranked and len(ranked) == 1 and len(ranked[0][2]) < min_agree:
            raise DivergentStateError(
                f"{method}: only {len(ranked[0][2])} endpoint(s) agreed; need {min_agree}",
                details={"method": method, "results": [(v, urls) for v, _, urls in ranked], "errors": errors},
            )
        raise DivergentStateError(
            f"{method}: no consensus among endpoints",
            details={
                "method": method,
                "buckets": [(v, urls) for v, _, urls in ranked],
                "errors": errors,
            },
        )

    def _latest_height(self) -> int:
        min_agree = int(self.constants["rpc"]["min_agree"])
        candidates = self._read_candidates()
        results = self._race(candidates, "eth_blockNumber", [])
        heights: list[int] = []
        for item in results:
            if item.error is not None:
                continue
            try:
                heights.append(int(item.value, 16))
            except (TypeError, ValueError):
                continue
        if len(heights) < min_agree:
            raise RpcError(
                f"chain {self.chain.chain_id}: need {min_agree} RPC endpoints, got {len(heights)}",
                code="insufficient_endpoints",
                details={"errors": [(i.url, i.error) for i in results if i.error]},
            )
        ordered = sorted(heights, reverse=True)
        return ordered[min_agree - 1]

    def latest_block(self, *, force: bool = False) -> dict:
        """Quorum-pinned latest block. Endpoints one block behind cannot poison the pin."""
        now = self.clock()
        with self._lock:
            if not force and self._block_cache and now - self._block_cache[0] < 1.0:
                return self._block_cache[2]
        height = self._latest_height()
        params = [hex(height), False]
        results = self._race(self._read_candidates(), "eth_getBlockByNumber", params)
        try:
            block = self._consensus_result("eth_getBlockByNumber", results)
        except DivergentStateError:
            # A lagging/limited endpoint can transiently miss the pinned height;
            # re-race the SAME height once. Persistent divergence still raises.
            time.sleep(0.5)
            results = self._race(self._read_candidates(), "eth_getBlockByNumber", params)
            block = self._consensus_result("eth_getBlockByNumber", results)
        if not isinstance(block, dict) or not block.get("hash"):
            raise RpcError(f"invalid block response at height {height}")
        block_number = int(block["number"], 16)
        if block_number != height:
            raise RpcError(f"endpoint returned block {block_number}, expected {height}")
        with self._lock:
            self._block_cache = (now, height, block)
        return block

    def latest_block_number(self) -> int:
        return int(self.latest_block()["number"], 16)

    def resolve_block(self, block: int | str | None, *, pin_latest: bool = True) -> str:
        if block is None or block == "latest":
            if pin_latest:
                return hex(self.latest_block_number())
            return "latest"
        if isinstance(block, int):
            if block < 0:
                raise RpcError("block number must be non-negative")
            return hex(block)
        if isinstance(block, str):
            if block.startswith("0x"):
                return block
            if block in ("finalized", "safe", "pending", "earliest"):
                return block
            if block.isdigit():
                return hex(int(block))
        raise RpcError(f"invalid block selector {block!r}")

    def _pin(self, method: str, params: list[Any], block: int | str | None) -> list[Any]:
        if method not in (
            "eth_getCode", "eth_getBalance", "eth_getStorageAt", "eth_call",
            "eth_getTransactionCount", "eth_getLogs", "eth_getBlockByNumber",
        ):
            return params
        call_params = list(params)
        selector = self.resolve_block(block)
        if method == "eth_getCode" and len(call_params) == 1:
            call_params.append(selector)
        elif method == "eth_getBalance" and len(call_params) == 1:
            call_params.append(selector)
        elif method == "eth_getStorageAt" and len(call_params) == 2:
            call_params.append(selector)
        elif method == "eth_call" and len(call_params) == 1:
            call_params.append(selector)
        elif method == "eth_getTransactionCount" and len(call_params) == 1:
            call_params.append(selector)
        elif method == "eth_getLogs":
            flt = dict(call_params[0])
            if "blockHash" not in flt:
                if "fromBlock" not in flt:
                    height = int(selector, 16) if selector.startswith("0x") and len(selector) > 2 else self.latest_block_number()
                    flt["fromBlock"] = hex(height)
                    flt["toBlock"] = hex(height)
                elif "toBlock" not in flt:
                    flt["toBlock"] = selector
            call_params[0] = flt
        elif method == "eth_getBlockByNumber" and block is not None and len(call_params) >= 1:
            call_params[0] = selector
        return call_params

    # ---- public API ----
    def call(
        self,
        method: str,
        params: list[Any] | None = None,
        *,
        critical: bool = True,
        block: int | str | None = None,
    ) -> Any:
        raw_params = list(params or [])
        if critical:
            pinned = self._pin(method, raw_params, block)
            candidates = [e for e in self._read_candidates() if e.cooldown_until <= self.clock()]
            if len(candidates) < int(self.constants["rpc"]["min_agree"]):
                candidates = self._read_candidates()
            results = self._race(candidates, method, pinned)
            return self._consensus_result(method, results)
        # non-critical: first healthy endpoint, fail over in score order
        last_exc: Exception | None = None
        for endpoint in self._read_candidates():
            try:
                return self._call_endpoint(endpoint, method, raw_params)
            except Exception as exc:
                last_exc = exc
                continue
        assert last_exc is not None
        raise RpcError(f"{method}: all RPC endpoints failed: {last_exc}") from last_exc

    def chain_id(self) -> int:
        value = self.call("eth_chainId", [], critical=True)
        parsed = int(value, 16) if isinstance(value, str) else int(value)
        if parsed != self.chain.chain_id:
            raise DivergentStateError(
                f"chain id mismatch: manifest {self.chain.chain_id}, RPC {value}"
            )
        return parsed

    def block_number(self) -> int:
        return self.latest_block_number()

    def get_block(self, block: int | str = "latest", full: bool = True) -> dict:
        if block == "latest":
            base = self.latest_block()
            selector = base["number"]
        else:
            selector = self.resolve_block(block, pin_latest=False)
        value = self.call(
            "eth_getBlockByNumber",
            [selector, full],
            critical=True,
            block=selector,
        )
        if not isinstance(value, dict):
            raise RpcError(f"block not found: {block}")
        return value

    def get_code(self, address: str, block: int | str | None = None) -> str:
        return self.call("eth_getCode", [address], critical=True, block=block)

    def get_balance(self, address: str, block: int | str | None = None) -> int:
        return int(self.call("eth_getBalance", [address], critical=True, block=block), 16)

    def get_transaction_count(self, address: str, block: int | str | None = None) -> int:
        return int(
            self.call("eth_getTransactionCount", [address], critical=True, block=block), 16
        )

    def get_storage_at(self, address: str, slot: str | int, block: int | str | None = None) -> str:
        slot_hex = hex(slot) if isinstance(slot, int) else slot
        return self.call(
            "eth_getStorageAt", [address, slot_hex], critical=True, block=block
        )

    def eth_call(
        self,
        to: str,
        data: str,
        block: int | str | None = None,
        *,
        from_address: str | None = None,
        value: int | None = None,
        critical: bool = True,
    ) -> str:
        payload: dict[str, Any] = {"to": to, "data": data}
        if from_address:
            payload["from"] = from_address
        if value is not None:
            payload["value"] = hex(value)
        return self.call("eth_call", [payload, "latest"], critical=critical, block=block)

    def get_logs(self, filter_params: dict, block: int | str | None = None) -> list[dict]:
        return self.call("eth_getLogs", [filter_params], critical=True, block=block)

    def get_receipt(self, tx_hash: str) -> dict | None:
        return self.call("eth_getTransactionReceipt", [tx_hash], critical=False)

    def get_receipt_consensus(self, tx_hash: str) -> dict | None:
        return self.call("eth_getTransactionReceipt", [tx_hash], critical=True)

    def get_transaction(self, tx_hash: str) -> dict | None:
        return self.call("eth_getTransactionByHash", [tx_hash], critical=False)

    # ---- submission endpoints ----
    def private_endpoints(self) -> list[Endpoint]:
        return [e for e in self._private if e.cooldown_until <= self.clock()] or list(self._private)

    def public_endpoints(self) -> list[Endpoint]:
        return [e for e in self._endpoints if e.cooldown_until <= self.clock()] or list(self._endpoints)

    def send_raw_transaction(self, raw_tx_hex: str, *, public: bool = False) -> str:
        pool = self.public_endpoints() if public else (self.private_endpoints() or self.public_endpoints())
        if not public and not pool:
            raise RpcError("no private or public endpoints available")
        last_exc: Exception | None = None
        for endpoint in pool:
            try:
                result = self._call_endpoint(endpoint, "eth_sendRawTransaction", [raw_tx_hex])
                return str(result)
            except Exception as exc:
                last_exc = exc
                # "already known" still yields the deterministic tx hash to the caller
                if "already known" in str(exc).lower():
                    return self.tx_hash_from_raw(raw_tx_hex)
        assert last_exc is not None
        raise RpcError(f"failed to submit raw transaction: {last_exc}") from last_exc

    def tx_hash_from_raw(self, raw_tx_hex: str) -> str:
        from eth_utils import keccak

        raw = bytes.fromhex(raw_tx_hex.removeprefix("0x"))
        return "0x" + keccak(raw).hex()

    def wait_for_receipt(self, tx_hash: str, timeout_s: float | None = None) -> dict:
        timeout = timeout_s if timeout_s is not None else float(self.constants["tx"]["tx_timeout_s"])
        confirmations = int(self.constants["tx"]["confirmations"])
        deadline = time.time() + timeout
        receipt = None
        while time.time() < deadline:
            receipt = self.get_receipt(tx_hash)
            if receipt and receipt.get("blockNumber"):
                if confirmations <= 1:
                    break
                head = self.latest_block_number()
                included = int(receipt["blockNumber"], 16)
                if head - included + 1 >= confirmations:
                    break
            time.sleep(0.25 if self.chain.block_time_s <= 2 else 1.0)
        if not receipt or not receipt.get("blockNumber"):
            raise RpcError(f"transaction {tx_hash} not confirmed within {timeout}s", code="tx_timeout")
        # reorg check: receipt block hash still canonical
        block_no = int(receipt["blockNumber"], 16)
        canonical = self.get_block(block_no, full=False)
        if canonical.get("hash", "").lower() != receipt.get("blockHash", "").lower():
            raise RpcError(f"reorg detected for transaction {tx_hash}", code="reorg")
        return receipt

    # ---- diagnostics ----
    def rpc_check(self) -> dict:
        results = self._race(self._read_candidates(), "eth_chainId", [])
        rows = []
        for item in results:
            endpoint = next(e for e in self.endpoints if e.url == item.url)
            ok = item.error is None and item.value is not None and int(item.value, 16) == self.chain.chain_id
            rows.append({
                "url": endpoint.url,
                "private": endpoint.private,
                "ok": ok,
                "chain_id": int(item.value, 16) if item.error is None and item.value is not None else None,
                "latency_ms": round(item.latency_ms, 2),
                "error": item.error,
            })
        ready = [r for r in rows if r["ok"] and not r["error"]]
        return {
            "chain_id": self.chain.chain_id,
            "chain": self.chain.name,
            "ok": len(ready) >= int(self.constants["rpc"]["min_agree"]),
            "min_agree": int(self.constants["rpc"]["min_agree"]),
            "endpoints": rows,
        }

    def archive_probe(self, block: int | None = None) -> dict:
        target = block if block is not None else int(self.constants["rpc"]["archive_probe_block"])
        results = self._race(self._read_candidates(), "eth_getBlockByNumber", [hex(target), False])
        available = []
        errors = []
        for item in results:
            if item.error is None and isinstance(item.value, dict) and item.value.get("number"):
                available.append(item.url)
            else:
                errors.append({"url": item.url, "error": item.error})
        return {
            "block": target,
            "available_on": available,
            "errors": errors,
            "ok": len(available) >= int(self.constants["rpc"]["min_agree"]),
        }


class RouterPool:
    """One cached router per chain for a repository/runtime."""

    def __init__(self, repo: DataRepository, transport: JsonRpcTransport | None = None):
        self.repo = repo
        self.transport = transport
        self._routers: dict[int, RpcRouter] = {}

    def for_chain(self, chain: str | int) -> RpcRouter:
        cfg = self.repo.chain(chain)
        if cfg.chain_id not in self._routers:
            self._routers[cfg.chain_id] = RpcRouter(
                cfg, self.repo.constants, transport=self.transport
            )
        return self._routers[cfg.chain_id]

    def close(self) -> None:
        for router in self._routers.values():
            router.close()
        self._routers.clear()
