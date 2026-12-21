"""Unit tests: crash-safe op state machine, nonce management, identity reuse."""
from __future__ import annotations

import pytest

from engine.errors import StateError


def test_op_transitions_happy_path(store):
    store.create_op("op1", 1, "exploit", {"target": "0x1"})
    assert store.get_op("op1")["state"] == "planned"
    store.transition_op("op1", ("planned",), "simulated", reason="pass")
    store.transition_op("op1", ("simulated",), "submitted", tx_hash="0xabc")
    row = store.transition_op("op1", ("submitted",), "confirmed", profit_usd=123.5)
    assert row["state"] == "confirmed"
    assert row["tx_hashes"] == ["0xabc"]
    assert row["profit_usd"] == 123.5


def test_op_illegal_transition_raises(store):
    store.create_op("op2", 1, "exploit", {})
    with pytest.raises(StateError):
        store.transition_op("op2", ("simulated",), "confirmed")


def test_op_transition_is_atomic(store):
    """CAS: after a state moved, an older transition must fail."""
    store.create_op("op3", 1, "exploit", {})
    store.transition_op("op3", ("planned",), "simulated")
    with pytest.raises(StateError):
        store.transition_op("op3", ("planned",), "simulated")


def test_nonce_bump_and_get(store):
    assert store.get_nonce(1, "0xAbC") is None
    assert store.bump_nonce(1, "0xAbC") == 0
    assert store.bump_nonce(1, "0xAbC") == 1
    assert store.get_nonce(1, "0xabc") == 2


def test_identity_reuse_rejected(store):
    store.record_identity("op1", 1, "0xaaa", "0xbbb", "0xccc", "0xddd", compiler_version="0.8.20",
                          tip_wei="1234")
    # same op id again is fine (upsert style not used; record_identity inserts)
    with pytest.raises(StateError) as exc:
        store.record_identity("op2", 1, "0xaaa", "0xeee", "0xfff", "0x111", compiler_version="0.8.20")
    assert "reuse" in str(exc.value)


def test_identity_tip_reuse_rejected(store):
    store.record_identity("op1", 1, "0x111", "0x222", "0x333", "0x444", tip_wei="777")
    with pytest.raises(StateError):
        store.record_identity("op2", 1, "0x555", "0x666", "0x777", "0x888", tip_wei="777")


def test_panic_scope(store):
    assert not store.is_panicked(1)
    store.panic("1")
    assert store.is_panicked(1)
    assert not store.is_panicked(10)
    store.panic("all")
    assert store.is_panicked(10)
    store.clear_panic("all")
    store.clear_panic("1")
    assert not store.is_panicked(1)
