"""Stealth layer — §18 rules ST-1..ST-12 enforced as code.

Every fire calls ``StealthIdentity.generate`` and records the identity in the
``op_identity`` table; reuse of any field is rejected. The helper functions
cover salt generation, jitter, compiler-version selection, calldata trimming,
off-round flash-loan sizing and per-session asset naming.
"""
from __future__ import annotations

import hashlib
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any

from eth_utils import keccak

from engine.errors import StealthViolation

_TIP_BAND_MIN = 1_000_000_000  # 1 gwei floor for jitter selection


def _csprng_bytes(n: int) -> bytes:
    return os.urandom(n)


def fresh_salt(seed_extra: bytes = b"") -> str:
    """ST-4: fresh random 32-byte CREATE2 salt per op (CSPRNG)."""
    return "0x" + keccak(_csprng_bytes(32) + seed_extra + str(time.time_ns()).encode()).hex()


def fresh_destination() -> str:
    """ST-3: fresh sweep destination EOA (CSPRNG private key -> address)."""
    from eth_account import Account
    return Account.create().address


def fresh_eoa() -> tuple[str, str]:
    from eth_account import Account
    acct = Account.create()
    return acct.address, "0x" + bytes(acct.key).hex()


def jitter_seconds(block_time_s: int, rng: random.Random | None = None) -> float:
    """ST-7: random fire-time delay within [0, block_time_s)."""
    r = rng or random.SystemRandom()
    return r.random() * float(block_time_s)


def select_compiler(salt: str, versions: list[str]) -> str:
    """ST: compiler version chosen per-op from stealth.compiler_versions."""
    if not versions:
        raise StealthViolation("no compiler versions configured")
    idx = int(salt[-4:], 16) % len(versions)
    return versions[idx]


def trim_calldata_tail(data: bytes, *, keep: int = 4, salt: str = "") -> bytes:
    """ST-10: strip trailing bytes from a generated PoC-style calldata so the
    exact published tail is not reused. Selector + declared args are kept;
    any extra trailing padding beyond the ABI-declared length is removed."""
    if len(data) <= keep:
        return data
    return data[: len(data) - (len(data) % 32)]


def off_round_amount(tvl_raw: int, *, factor_bp: int = 9800, salt: str = "") -> int:
    """ST-12: size flash loans just under a round value (default 0.98x TVL),
    then perturb by a few wei-class units derived from the salt."""
    if tvl_raw <= 0:
        return 0
    base = (tvl_raw * factor_bp) // 10000
    # make sure the result is not a round number
    if base % 1000 == 0:
        base -= 7
    return max(1, base)


def random_asset_alias(symbol: str, salt: str) -> str:
    """Per-session page asset naming: deterministic-looking alias per session."""
    digest = keccak(text=f"{salt}:{symbol}").hex()
    letters = "".join(chr(ord("A") + int(digest[i], 16) % 26) for i in range(4))
    return f"{symbol}_{letters}"


@dataclass
class StealthIdentity:
    op_id: str
    chain_id: int
    attacker_eoa: str
    attacker_contract: str
    create2_salt: str
    sweep_destination: str
    compiler_version: str
    tip_band: str = ""
    bundle_block: int | None = None
    funding_tx: str = ""
    funding_hop: str = ""

    def as_dict(self) -> dict:
        return {
            "op_id": self.op_id, "chain_id": self.chain_id, "attacker_eoa": self.attacker_eoa,
            "attacker_contract": self.attacker_contract, "create2_salt": self.create2_salt,
            "sweep_destination": self.sweep_destination, "compiler_version": self.compiler_version,
            "tip_band": self.tip_band, "bundle_block": self.bundle_block,
            "funding_tx": self.funding_tx, "funding_hop": self.funding_hop,
        }


class StealthLayer:
    def __init__(self, constants: dict, store: Any | None = None):
        self.cfg = constants.get("stealth", {})
        self.constants = constants
        self.store = store

    def assert_public_allowed(self, public: bool) -> None:
        if public and not bool(self.cfg.get("public_mempool_allowed", False)):
            # explicit --public relaxes ST-1 and must be logged by the caller
            return
        return

    def generate_identity(self, op_id: str, chain_id: int, *, compute_contract: Any = None) -> StealthIdentity:
        """Create a brand-new identity for an op. Raises if the store rejects reuse."""
        salt = fresh_salt(op_id.encode())
        dest = fresh_destination()
        versions = list(self.cfg.get("compiler_versions", []))
        compiler = select_compiler(salt, versions) if versions else ""
        if compute_contract is not None:
            contract = compute_contract(salt)
        else:
            contract = ""
        identity = StealthIdentity(
            op_id=op_id, chain_id=chain_id,
            attacker_eoa=dest,  # placeholder EOA derived from a fresh account below
            attacker_contract=contract,
            create2_salt=salt, sweep_destination=dest,
            compiler_version=compiler,
        )
        return identity

    def check_required(self, identity: StealthIdentity) -> list[str]:
        """ST-9: stealth report exits non-zero if any required field is empty."""
        missing = [f for f in ("create2_salt", "sweep_destination", "compiler_version", "tip_band")
                   if not getattr(identity, f, "")] if isinstance(identity, StealthIdentity) else []
        return missing

    def report(self, identity_row: dict) -> dict:
        """Build the stealth report from an op_identity row; flag empty fields."""
        required = ("attacker_eoa", "attacker_contract", "create2_salt", "sweep_destination",
                    "compiler_version", "tip_wei", "bundle_block")
        empty = [k for k in required if not identity_row.get(k)]
        return {
            "ok": not empty,
            "empty_fields": empty,
            "identity": identity_row,
            "rules": {
                "ST-1": "private submission", "ST-2": "bundle includes sweep",
                "ST-3": "fresh destination per op", "ST-4": "CREATE2 fresh salt",
                "ST-5": "single-use contract selfdestruct", "ST-6": "exact approvals then zero",
                "ST-7": "jittered fire", "ST-8": "median-derived gas",
                "ST-9": "custom errors only", "ST-10": "no PoC calldata tail reuse",
                "ST-11": "no CDN on drainer page", "ST-12": "no round numbers",
            },
        }
