"""Asset discovery for a victim wallet: ERC-20/721/1155 enumeration.

Sources: token manifest (data/tokens.yaml), previously discovered tokens in the
state store, and Transfer/Approval logs in a recent window. Every candidate is
cross-checked with a live balanceOf call; hostile tokens are handled by reading
the actual balance rather than trusting transfer amounts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engine.abi import decode_return, encode_call
from engine.data import DataRepository
from engine.rpc.router import RpcRouter

TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
APPROVAL_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"


@dataclass
class Asset:
    address: str
    symbol: str
    decimals: int
    kind: str = "erc20"
    balance: int = 0
    usd: float = 0.0
    token_ids: list[int] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "address": self.address, "symbol": self.symbol, "decimals": self.decimals,
            "kind": self.kind, "balance": str(self.balance), "usd": self.usd,
            "token_ids": self.token_ids,
        }


class AssetDiscovery:
    def __init__(self, repo: DataRepository, router: RpcRouter, store: Any | None = None,
                 price_engine: Any | None = None):
        self.repo = repo
        self.router = router
        self.chain = router.chain
        self.store = store
        self.prices = price_engine

    # ---- ERC20 reads ----
    def _erc20_balance(self, token: str, owner: str, block: int) -> int:
        data = "0x" + encode_call(self.repo.abi("ERC20"), "balanceOf", [owner]).hex()
        raw = self.router.eth_call(token, data, block=block)
        return int(decode_return(self.repo.abi("ERC20"), "balanceOf", bytes.fromhex(raw[2:]))[0])

    def _erc20_metadata(self, token: str, block: int) -> tuple[str, int] | None:
        try:
            sym_raw = self.router.eth_call(
                token, "0x" + encode_call(self.repo.abi("ERC20"), "symbol", []).hex(), block=block
            )
            symbol = decode_return(self.repo.abi("ERC20"), "symbol", bytes.fromhex(sym_raw[2:]))[0]
        except Exception:
            symbol = "?"
        try:
            dec_raw = self.router.eth_call(
                token, "0x" + encode_call(self.repo.abi("ERC20"), "decimals", []).hex(), block=block
            )
            decimals = int(decode_return(self.repo.abi("ERC20"), "decimals", bytes.fromhex(dec_raw[2:]))[0])
        except Exception:
            decimals = 18
        return symbol, decimals

    def _is_contract(self, address: str, block: int) -> bool:
        try:
            code = self.router.get_code(address, block=block)
            return bool(code and code != "0x")
        except Exception:
            return False

    # ---- log-derived candidates ----
    def _log_tokens(self, owner: str, block: int, window: int) -> set[str]:
        found: set[str] = set()
        owner_topic = "0x" + "0" * 24 + owner.lower()[2:]
        try:
            logs = self.router.get_logs({
                "fromBlock": hex(max(0, block - window)),
                "toBlock": hex(block),
                "topics": [TRANSFER_TOPIC, None, owner_topic],
            }, block=block)
            for log in logs:
                addr = log.get("address")
                if addr:
                    found.add(addr.lower())
        except Exception:
            found = set()
        return found

    # ---- main entry ----
    def discover(self, owner: str, block: int | None = None, *, window: int = 50000,
                 min_usd: float = 0.0) -> list[Asset]:
        head = block if block is not None else self.router.latest_block_number()
        candidates: dict[str, tuple[str, int]] = {}
        # manifest tokens first
        for t in self.repo.token_list(self.chain.chain_id):
            candidates[t.address.lower()] = (t.symbol, t.decimals)
        # remembered tokens
        if self.store:
            for row in self.store.known_tokens(self.chain.chain_id):
                candidates.setdefault(row["address"].lower(), (row["symbol"], row["decimals"]))
        # log-derived tokens (endpoint may not index logs; ignore failures)
        for addr in self._log_tokens(owner, head, window):
            if addr not in candidates and self._is_contract(addr, head):
                meta = self._erc20_metadata(addr, head)
                if meta:
                    candidates[addr] = meta
        assets: list[Asset] = []
        for addr, (symbol, decimals) in candidates.items():
            if not self._is_contract(addr, head):
                continue
            try:
                bal = self._erc20_balance(addr, owner, head)
            except Exception:
                continue
            if bal <= 0:
                continue
            usd = 0.0
            if self.prices is not None:
                try:
                    usd = self.prices.amount_to_usd(addr, bal, decimals, symbol)
                except Exception:
                    usd = 0.0
            if usd < min_usd:
                continue
            assets.append(Asset(address=addr, symbol=symbol, decimals=decimals, kind="erc20",
                                balance=bal, usd=usd))
            if self.store:
                self.store.remember_token(self.chain.chain_id, addr, symbol, decimals)
        # native balance
        native = self.router.get_balance(owner, block=head)
        if native > 0:
            usd = 0.0
            if self.prices is not None:
                try:
                    usd = (native / 1e18) * self.prices.eth_usd().price_usd
                except Exception:
                    usd = 0.0
            if usd >= min_usd:
                assets.append(Asset(address="0x" + "0" * 40, symbol=self.chain.native_symbol,
                                    decimals=self.chain.native_decimals, kind="native",
                                    balance=native, usd=usd))
        assets.sort(key=lambda a: a.usd, reverse=True)
        return assets
