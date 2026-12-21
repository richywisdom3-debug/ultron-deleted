"""Encrypted keystore for all private keys.

Every key is AES-256-GCM encrypted at rest with a scrypt-derived key from the
operator passphrase (``ULTRON_KEYSTORE_PASSWORD`` or interactive prompt).
The passphrase is never persisted. Keys are never logged or printed.
"""
from __future__ import annotations

import base64
import getpass
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from eth_account import Account

from engine.config import RuntimeConfig, load_runtime_config
from engine.errors import KeystoreError

_SCRYPT_N = 2 ** 15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_LEN = 16
_NONCE_LEN = 12


def _derive(passphrase: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(passphrase.encode("utf-8"))


def _get_passphrase(create: bool = False) -> str:
    env = os.environ.get("ULTRON_KEYSTORE_PASSWORD", "")
    if env:
        return env
    if not os.isatty(0):
        raise KeystoreError(
            "keystore passphrase unavailable: set ULTRON_KEYSTORE_PASSWORD or run interactively"
        )
    if create:
        first = getpass.getpass("New ULTRON keystore passphrase: ")
        second = getpass.getpass("Confirm passphrase: ")
        if first != second:
            raise KeystoreError("passphrases do not match")
        if len(first) < 8:
            raise KeystoreError("passphrase must be at least 8 characters")
        return first
    return getpass.getpass("ULTRON keystore passphrase: ")


class Keystore:
    """File-per-key encrypted keystore.

    Each file is JSON: version, address, kdf params, ciphertext, nonce.
    """

    def __init__(self, directory: str | Path | None = None, runtime: RuntimeConfig | None = None):
        self.runtime = runtime or load_runtime_config()
        self.dir = Path(directory) if directory is not None else self.runtime.keystore_dir
        self.dir.mkdir(parents=True, exist_ok=True)
        self._passphrase: str | None = None

    def _pass(self, create: bool = False) -> str:
        if self._passphrase is None:
            self._passphrase = _get_passphrase(create=create)
        return self._passphrase

    def unlock(self, passphrase: str) -> None:
        self._passphrase = passphrase

    # ---- key lifecycle ----
    def new(self, label: str = "op") -> tuple[str, str]:
        acct = Account.create()
        self._save(acct.key, label)
        return acct.address, label

    def import_key(self, private_key: str, label: str = "op") -> str:
        if not private_key.startswith("0x"):
            private_key = "0x" + private_key
        try:
            acct = Account.from_key(private_key)
        except Exception as exc:
            raise KeystoreError(f"invalid private key: {exc}") from exc
        self._save(bytes.fromhex(private_key[2:]), label)
        return acct.address

    def label_for(self, address: str) -> str | None:
        target = address.lower()
        for p in self.dir.glob("*.json"):
            try:
                meta = json.loads(p.read_text())
            except Exception:
                continue
            if str(meta.get("address", "")).lower() == target:
                return p.stem
        return None

    def _path_for(self, label: str) -> Path:
        safe = "".join(c for c in label if c.isalnum() or c in "-_") or "key"
        return self.dir / f"{safe}.json"

    def _save(self, key_bytes: bytes, label: str) -> Path:
        path = self._path_for(label)
        if path.exists():
            raise KeystoreError(f"keystore entry {label!r} already exists")
        passphrase = self._pass(create=True)
        salt = secrets.token_bytes(_SALT_LEN)
        nonce = secrets.token_bytes(_NONCE_LEN)
        derived = _derive(passphrase, salt)
        ciphertext = AESGCM(derived).encrypt(nonce, key_bytes, label.encode("utf-8"))
        acct = Account.from_key(key_bytes)
        doc = {
            "version": 1,
            "address": acct.address,
            "label": label,
            "created_at": time.time(),
            "kdf": "scrypt",
            "kdfparams": {"n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P, "salt": salt.hex()},
            "cipher": "aes-256-gcm",
            "nonce": nonce.hex(),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
        path.write_text(json.dumps(doc, indent=2) + "\n")
        os.chmod(path, 0o600)
        return path

    def _load_doc(self, label: str) -> dict:
        path = self._path_for(label)
        if not path.exists():
            raise KeystoreError(f"no keystore entry labelled {label!r}")
        return json.loads(path.read_text())

    def _decrypt(self, doc: dict) -> bytes:
        passphrase = self._pass()
        salt = bytes.fromhex(doc["kdfparams"]["salt"])
        nonce = bytes.fromhex(doc["nonce"])
        ciphertext = base64.b64decode(doc["ciphertext"])
        derived = _derive(passphrase, salt)
        try:
            return AESGCM(derived).decrypt(nonce, ciphertext, doc["label"].encode("utf-8"))
        except Exception as exc:
            raise KeystoreError("keystore decryption failed (wrong passphrase or corrupt file)") from exc

    def get_account(self, label: str) -> Any:
        doc = self._load_doc(label)
        key = self._decrypt(doc)
        acct = Account.from_key(key)
        if acct.address.lower() != doc["address"].lower():
            raise KeystoreError("keystore address mismatch")
        return acct

    def get_private_key(self, label: str) -> bytes:
        doc = self._load_doc(label)
        return self._decrypt(doc)

    def list_keys(self) -> list[dict]:
        out = []
        for p in sorted(self.dir.glob("*.json")):
            try:
                doc = json.loads(p.read_text())
                out.append({"label": doc.get("label", p.stem), "address": doc.get("address", ""),
                            "created_at": doc.get("created_at")})
            except Exception:
                continue
        return out

    def sign_typed_data(self, label: str, typed_data: dict) -> str:
        acct = self.get_account(label)
        signed = acct.sign_typed_data(full_message=typed_data)
        return "0x" + bytes(signed.signature).hex()

    def sign_message(self, label: str, message: str | bytes) -> str:
        from eth_account.messages import encode_defunct
        acct = self.get_account(label)
        if isinstance(message, str):
            message = message.encode("utf-8")
        signed = acct.sign_message(encode_defunct(primitive=message))
        return "0x" + bytes(signed.signature).hex()
