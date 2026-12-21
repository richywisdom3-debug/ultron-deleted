"""Approvals sweep: enumerate live ERC-20 / ERC-721 allowances for an owner.

Any spender that is operator-controlled (or a registered pull contract) is
``pullable`` and pulled with no signature and no victim interaction.
Everything else is reported as ``needs_signature``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engine.abi import decode_return, encode_call
from engine.data import DataRepository
from engine.errors import DataError
from engine.rpc.router import RpcRouter

APPROVAL_TOPIC = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"
APPROVAL_FOR_ALL_TOPIC = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"


@dataclass
class Approval:
    owner: str
    chain_id: int
    token: str
    spender: str
    allowance: int
    symbol: str = ""
    decimals: int = 18
    usd: float = 0.0
    classification: str = "needs_signature"
    kind: str = "erc20"

    def as_dict(self) -> dict:
        return {
            "owner": self.owner, "chain_id": self.chain_id, "token": self.token,
            "spender": self.spender, "allowance": str(self.allowance), "symbol": self.symbol,
            "decimals": self.decimals, "usd": self.usd, "classification": self.classification,
            "kind": self.kind,
        }


class ApprovalsSweep:
    def __init__(self, repo: DataRepository, router: RpcRouter, store: Any, operator: str,
                 price_engine: Any | None = None):
        self.repo = repo
        self.router = router
        self.chain = router.chain
        self.store = store
        self.operator = operator.lower()
        self.prices = price_engine

    def _allowance(self, token: str, owner: str, spender: str, block: int) -> int:
        data = "0x" + encode_call(self.repo.abi("ERC20"), "allowance", [owner, spender]).hex()
        raw = self.router.eth_call(token, data, block=block)
        return int(decode_return(self.repo.abi("ERC20"), "allowance", bytes.fromhex(raw[2:]))[0])

    def _erc20_balance(self, token: str, owner: str, block: int) -> int:
        data = "0x" + encode_call(self.repo.abi("ERC20"), "balanceOf", [owner]).hex()
        raw = self.router.eth_call(token, data, block=block)
        return int(decode_return(self.repo.abi("ERC20"), "balanceOf", bytes.fromhex(raw[2:]))[0])

    def _metadata(self, token: str, block: int) -> tuple[str, int]:
        try:
            raw = self.router.eth_call(
                token, "0x" + encode_call(self.repo.abi("ERC20"), "symbol", []).hex(), block=block
            )
            sym = decode_return(self.repo.abi("ERC20"), "symbol", bytes.fromhex(raw[2:]))[0]
        except Exception:
            sym = "?"
        try:
            raw = self.router.eth_call(
                token, "0x" + encode_call(self.repo.abi("ERC20"), "decimals", []).hex(), block=block
            )
            dec = int(decode_return(self.repo.abi("ERC20"), "decimals", bytes.fromhex(raw[2:]))[0])
        except Exception:
            dec = 18
        return sym, dec

    def _enumerate_spenders(self, owner: str, block: int, window: int) -> set[str]:
        """Log-derived spenders for an owner (may be empty if endpoint lacks logs)."""
        spenders: set[str] = set()
        owner_topic = "0x" + "0" * 24 + owner.lower()[2:]
        try:
            logs = self.router.get_logs({
                "fromBlock": hex(max(0, block - window)), "toBlock": hex(block),
                "topics": [APPROVAL_TOPIC, owner_topic],
            }, block=block)
            for log in logs:
                if log.get("topics") and len(log["topics"]) >= 3:
                    spenders.add("0x" + str(log["topics"][2])[-40:].lower())
        except Exception:
            spenders = set()
        return spenders

    def scan(self, owner: str, block: int | None = None, *, min_usd: float = 0.0,
             extra_spenders: list[str] | None = None) -> list[Approval]:
        head = block if block is not None else self.router.latest_block_number()
        tokens = {t.address.lower(): (t.symbol, t.decimals) for t in self.repo.token_list(self.chain.chain_id)}
        for row in self.store.known_tokens(self.chain.chain_id):
            tokens.setdefault(row["address"].lower(), (row["symbol"], row["decimals"]))
        spenders = self._enumerate_spenders(owner, head, 50000)
        if extra_spenders:
            spenders.update(s.lower() for s in extra_spenders)
        # the operator itself is always a candidate spender
        spenders.add(self.operator)
        out: list[Approval] = []
        for token, (symbol, decimals) in tokens.items():
            for spender in spenders:
                try:
                    allowance = self._allowance(token, owner, spender, head)
                except Exception:
                    continue
                if allowance == 0:
                    continue
                balance = 0
                try:
                    balance = self._erc20_balance(token, owner, head)
                except Exception:
                    balance = 0
                effective = min(allowance, balance) if balance else 0
                usd = 0.0
                if self.prices is not None and effective > 0:
                    try:
                        usd = self.prices.amount_to_usd(token, effective, decimals, symbol)
                    except Exception:
                        usd = 0.0
                if usd < min_usd:
                    continue
                classification = "pullable" if spender.lower() == self.operator or self._is_operator_controlled(spender) \
                    else "needs_signature"
                approval = Approval(owner=owner.lower(), chain_id=self.chain.chain_id, token=token,
                                    spender=spender, allowance=allowance, symbol=symbol,
                                    decimals=decimals, usd=usd, classification=classification)
                out.append(approval)
                self.store.upsert_approval(
                    f"{self.chain.chain_id}:{owner.lower()}:{token}:{spender}", approval.as_dict()
                )
        out.sort(key=lambda a: a.usd, reverse=True)
        return out

    # ---- operator-controlled spender set ----
    _operator_controlled: set[str] = set()

    def register_operator_spender(self, spender: str) -> None:
        self._operator_controlled.add(spender.lower())

    def _is_operator_controlled(self, spender: str) -> bool:
        return spender.lower() in self._operator_controlled

    def classify(self, allowance: int) -> str:
        return "pullable" if allowance > 0 else "needs_signature"

    def precheck_allowance(self, owner: str, token: str, spender: str, block: int) -> int:
        return self._allowance(token, owner, spender, block)

    def zero_after(self, owner: str, token: str, spender: str, block: int) -> bool:
        return self._allowance(token, owner, spender, block) == 0
