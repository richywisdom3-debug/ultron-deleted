"""Stealth rules (ST-1..ST-12) unit tests: T1-T10 simulation at unit level."""
from __future__ import annotations

import random

import pytest

from engine.errors import StealthViolation
from engine.stealth import (
    StealthLayer, fresh_salt, fresh_destination, select_compiler, off_round_amount,
    jitter_seconds, random_asset_alias,
)


def _constants():
    import yaml
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "data"
    return yaml.safe_load((root / "constants.yaml").read_text())


def test_st4_fresh_salt_per_call():
    salts = {fresh_salt() for _ in range(200)}
    assert len(salts) == 200
    assert all(s.startswith("0x") and len(s) == 66 for s in salts)


def test_st3_fresh_destinations():
    dests = {fresh_destination() for _ in range(100)}
    assert len(dests) == 100


def test_compiler_selection_uses_configured_list():
    versions = _constants()["stealth"]["compiler_versions"]
    chosen = {select_compiler(fresh_salt(), versions) for _ in range(200)}
    assert chosen <= set(versions)
    assert len(chosen) > 1


def test_st12_off_round_amount_not_round():
    amount = off_round_amount(1_200_000 * 10**18)
    assert amount < 1_200_000 * 10**18
    assert amount % 1000 != 0
    # ~0.98x TVL
    assert abs(amount / (1_200_000 * 10**18) - 0.98) < 0.001


def test_st7_jitter_distribution_non_constant():
    values = {round(jitter_seconds(12), 6) for _ in range(200)}
    assert len(values) > 50
    assert all(0 <= v < 12 for v in values)


def test_st10_calldata_tail_trim():
    from engine.stealth import trim_calldata_tail
    padded = bytes(range(100))
    trimmed = trim_calldata_tail(padded)
    assert len(trimmed) % 32 == 0
    assert len(trimmed) <= len(padded)


def test_st12_no_round_numbers_in_flashloan_size():
    for tvl in (10**21, 5 * 10**20, 123456789 * 10**12):
        amt = off_round_amount(tvl)
        assert amt % 100 != 0 or amt % 1000 != 0


def test_per_session_asset_alias_is_deterministic_per_salt():
    a1 = random_asset_alias("USDC", "0xaaa")
    a2 = random_asset_alias("USDC", "0xaaa")
    b = random_asset_alias("USDC", "0xbbb")
    assert a1 == a2
    assert a1 != b
    assert a1.startswith("USDC_")


def test_stealth_report_flags_empty_fields(store):
    store.record_identity("opX", 1, "0xaaa", "0xbbb", "0xccc", "0xddd",
                          compiler_version="0.8.20", tip_wei="1", bundle_block=None)
    layer = StealthLayer(_constants(), store)
    report = layer.report(store.get_identity("opX"))
    assert report["ok"] is False
    assert "bundle_block" in report["empty_fields"]


def test_stealth_report_ok_when_complete(store):
    store.record_identity("opY", 1, "0xaaa", "0xbbb", "0xccc", "0xddd",
                          compiler_version="0.8.20", tip_wei="1", bundle_block=100)
    layer = StealthLayer(_constants(), store)
    report = layer.report(store.get_identity("opY"))
    assert report["ok"] is True
    assert report["empty_fields"] == []
