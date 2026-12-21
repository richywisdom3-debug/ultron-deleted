"""Unit tests: encrypted keystore round-trip and redaction."""
from __future__ import annotations

import json

import pytest

from engine.errors import KeystoreError
from state.keystore import Keystore


def test_new_key_roundtrip(keystore):
    address, label = keystore.new("opkey")
    assert address.startswith("0x") and len(address) == 42
    acct = keystore.get_account("opkey")
    assert acct.address.lower() == address.lower()
    assert keystore.get_private_key("opkey").hex() in acct.key.hex()
    assert keystore.list_keys()[0]["address"] == address


def test_key_file_contains_no_plaintext_key(keystore, tmp_path):
    address, _ = keystore.new("secretkey")
    raw = (tmp_path / "keystore" / "secretkey.json").read_text()
    priv = keystore.get_private_key("secretkey").hex()
    assert priv not in raw
    doc = json.loads(raw)
    assert doc["cipher"] == "aes-256-gcm"
    assert doc["kdf"] == "scrypt"
    assert doc["address"].lower() == address.lower()


def test_wrong_passphrase_fails(tmp_path):
    ks = Keystore(directory=tmp_path / "ks")
    ks.unlock("correct-horse")
    ks.new("k")
    ks2 = Keystore(directory=tmp_path / "ks")
    ks2.unlock("wrong-horse")
    with pytest.raises(KeystoreError):
        ks2.get_account("k")


def test_duplicate_label_rejected(keystore):
    keystore.new("dup")
    with pytest.raises(KeystoreError):
        keystore.new("dup")


def test_import_key(keystore):
    priv = "0x" + "11" * 32
    address = keystore.import_key(priv, "imported")
    assert keystore.get_account("imported").address.lower() == address.lower()


def test_log_redaction_hides_key_values():
    from engine.logging import redact
    out = redact({"private_key": "0x" + "ab" * 32, "amount": 5, "note": "Bearer abc123"})
    assert out["private_key"] == "<redacted>"
    assert out["amount"] == 5
    assert "abc123" not in str(out["note"])
