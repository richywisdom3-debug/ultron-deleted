"""Unit tests: EIP-712 hash vectors (Permit2 PermitBatch + PermitSingle, EIP-2612)."""
from __future__ import annotations

from eth_account import Account
from eth_account.messages import encode_typed_data, _hash_eip191_message

from drainer.routes.registry import typed_data_hash, RouteRegistry

PERMIT2_BATCH = {
    "domain": {"name": "Permit2", "chainId": 1,
               "verifyingContract": "0x000000000022D473030F116dDEE9F6B43aC78BA3"},
    "types": {
        "PermitDetails": [
            {"name": "token", "type": "address"}, {"name": "amount", "type": "uint160"},
            {"name": "expiration", "type": "uint48"}, {"name": "nonce", "type": "uint48"},
        ],
        "PermitBatch": [
            {"name": "details", "type": "PermitDetails[]"}, {"name": "spender", "type": "address"},
            {"name": "sigDeadline", "type": "uint256"},
        ],
        "EIP712Domain": [
            {"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"},
            {"name": "verifyingContract", "type": "address"},
        ],
    },
    "primaryType": "PermitBatch",
    "message": {
        "details": [{"token": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
                     "amount": "1000000000000000000", "expiration": "2000000000", "nonce": "0"}],
        "spender": "0x1111111111111111111111111111111111111111",
        "sigDeadline": "2000000000",
    },
}


def _digest_via_eth_account(typed_data: dict) -> str:
    msg = encode_typed_data(full_message=typed_data)
    return "0x" + _hash_eip191_message(msg).hex()


def test_permit2_batch_digest_matches_eth_account():
    ours = typed_data_hash(PERMIT2_BATCH)
    theirs = _digest_via_eth_account(PERMIT2_BATCH)
    assert ours == theirs


def test_permit2_batch_signature_roundtrip():
    acct = Account.create()
    signed = acct.sign_typed_data(full_message=PERMIT2_BATCH)
    digest = _digest_via_eth_account(PERMIT2_BATCH)
    recovered = Account.recover_message(encode_typed_data(full_message=PERMIT2_BATCH), signature=signed.signature)
    assert recovered == acct.address


def test_permit2_single_digest_matches_eth_account():
    single = {
        "domain": {"name": "Permit2", "chainId": 1,
                   "verifyingContract": "0x000000000022D473030F116dDEE9F6B43aC78BA3"},
        "types": {
            "PermitDetails": [
                {"name": "token", "type": "address"}, {"name": "amount", "type": "uint160"},
                {"name": "expiration", "type": "uint48"}, {"name": "nonce", "type": "uint48"},
            ],
            "PermitSingle": [
                {"name": "details", "type": "PermitDetails"}, {"name": "spender", "type": "address"},
                {"name": "sigDeadline", "type": "uint256"},
            ],
            "EIP712Domain": [
                {"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
        },
        "primaryType": "PermitSingle",
        "message": {
            "details": {"token": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
                        "amount": "500", "expiration": "2000000000", "nonce": "1"},
            "spender": "0x1111111111111111111111111111111111111111",
            "sigDeadline": "2000000000",
        },
    }
    assert typed_data_hash(single) == _digest_via_eth_account(single)


def test_eip2612_digest_matches_eth_account():
    permit = {
        "domain": {"name": "USD Coin", "version": "2", "chainId": 1,
                   "verifyingContract": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"},
        "types": {
            "Permit": [
                {"name": "owner", "type": "address"}, {"name": "spender", "type": "address"},
                {"name": "value", "type": "uint256"}, {"name": "nonce", "type": "uint256"},
                {"name": "deadline", "type": "uint256"},
            ],
            "EIP712Domain": [
                {"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"},
            ],
        },
        "primaryType": "Permit",
        "message": {
            "owner": "0x2222222222222222222222222222222222222222",
            "spender": "0x3333333333333333333333333333333333333333",
            "value": "1000", "nonce": "0", "deadline": "2000000000",
        },
    }
    assert typed_data_hash(permit) == _digest_via_eth_account(permit)


def test_registry_payload_hashes_identically_to_its_json(repo):
    """Rule 12: the typed data the page serves must hash identically to what the
    operator executes. Recompute from a JSON round-trip of the payload."""
    import json
    chain = repo.chain(1)
    registry = RouteRegistry(repo, chain)
    payload = registry.permit2_batch_payload(
        "0x2222222222222222222222222222222222222222",
        [{"address": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "balance": "1000"}],
        "0x1111111111111111111111111111111111111111",
        deadline=2000000000,
    )
    wire = json.loads(json.dumps(payload))
    assert typed_data_hash(wire) == typed_data_hash(payload)
    assert wire["primaryType"] == "PermitBatch"
    assert set(wire) == {"domain", "types", "primaryType", "message"}
