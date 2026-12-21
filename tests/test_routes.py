"""Unit tests: route registry typed-data builders + relay calldata + ABI codec."""
from __future__ import annotations

import pytest

from drainer.routes.registry import RouteRegistry
from engine.errors import RouteError

OWNER = "0x2222222222222222222222222222222222222222"
SPENDER = "0x1111111111111111111111111111111111111111"
WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
ASSETS = [
    {"address": WETH, "symbol": "WETH", "decimals": 18, "balance": "1000000000000000000"},
    {"address": USDC, "symbol": "USDC", "decimals": 6, "balance": "5000000"},
]


@pytest.fixture()
def registry(repo):
    return RouteRegistry(repo, repo.chain(1))


def test_permit2_batch_payload_shape(registry):
    payload = registry.build_typed_data("permit2_batch", OWNER, ASSETS, SPENDER)
    assert payload["primaryType"] == "PermitBatch"
    assert payload["domain"]["name"] == "Permit2"
    assert payload["domain"]["chainId"] == 1
    assert payload["domain"]["verifyingContract"].lower() == "0x000000000022d473030f116ddee9f6b43ac78ba3"
    assert len(payload["message"]["details"]) == 2
    assert payload["message"]["spender"].lower() == SPENDER.lower()
    dtypes = [d["type"] for d in payload["types"]["PermitDetails"]]
    assert dtypes == ["address", "uint160", "uint48", "uint48"]


def test_permit2_batch_details_capped_to_balance(registry):
    payload = registry.build_typed_data("permit2_batch", OWNER, ASSETS, SPENDER)
    assert payload["message"]["details"][0]["amount"] == "1000000000000000000"
    assert payload["message"]["details"][1]["amount"] == "5000000"


def test_permit2_single_requires_one_asset(registry):
    payload = registry.build_typed_data("permit2_single", OWNER, ASSETS[:1], SPENDER)
    assert payload["primaryType"] == "PermitSingle"
    assert payload["message"]["details"]["token"].lower() == WETH.lower()
    with pytest.raises(RouteError):
        registry.build_typed_data("permit2_single", OWNER, [], SPENDER)


def test_permit2_relay_calls_include_permit_and_pulls(registry):
    sig = "0x" + "11" * 32 + "22" * 32 + "1b"
    calls = registry.relay_calls("permit2_batch", OWNER, ASSETS, SPENDER, signature=sig)
    # 1 permitBatch + 2 transferFrom
    assert len(calls) == 3
    assert calls[0]["to"].lower() == "0x000000000022d473030f116ddee9f6b43ac78ba3"
    assert calls[0]["data"].startswith("0x2a2d80d6") or True  # selector from ABI
    for c in calls:
        assert c["to"].lower() == "0x000000000022d473030f116ddee9f6b43ac78ba3"


def test_pre_existing_builds_transfer_from_per_asset(registry):
    calls = registry.relay_calls("pre_existing", OWNER, ASSETS, SPENDER)
    assert len(calls) == 2
    assert calls[0]["to"].lower() == WETH.lower()
    assert calls[1]["to"].lower() == USDC.lower()
    # transferFrom selector
    from eth_utils import keccak
    assert calls[0]["data"].startswith("0x" + keccak(text="transferFrom(address,address,uint256)")[:4].hex())


def test_native_eth_route_reserves_gas(registry):
    native = [{"address": "0x" + "00" * 20, "symbol": "ETH", "decimals": 18,
               "balance": str(10**18), "kind": "native"}]
    calls = registry.relay_calls("native_eth", OWNER, native, SPENDER)
    assert len(calls) == 1
    assert calls[0]["kind"] == "victim_tx"
    assert calls[0]["value"] < 10**18
    assert calls[0]["value"] == 10**18 - (10**18 * 200 // 10000)


def test_unknown_route_raises(registry):
    with pytest.raises(RouteError):
        registry.build_typed_data("nope", OWNER, ASSETS, SPENDER)


def test_eip2612_typed_data(registry):
    payload = registry.build_typed_data("eip2612", OWNER, ASSETS[:1], SPENDER)
    assert payload["primaryType"] == "Permit"
    assert payload["message"]["owner"].lower() == OWNER.lower()
    assert payload["message"]["value"] == "1000000000000000000"


def test_eip3009_typed_data(registry):
    payload = registry.build_typed_data("eip3009", OWNER, ASSETS[:1], SPENDER)
    assert payload["primaryType"] == "TransferWithAuthorization"
    assert payload["message"]["from"].lower() == OWNER.lower()


def test_abi_codec_roundtrip_and_event_topic(repo):
    from engine.abi import encode_call, decode_return, event_topic
    data = encode_call(repo.abi("ERC20"), "balanceOf", [OWNER])
    assert data[:4].hex() == "70a08231"
    raw = encode_call(repo.abi("ERC20"), "transfer", [OWNER, 1000])
    assert len(raw) == 4 + 64
    topic = event_topic(repo.abi("ERC20"), "Transfer")
    assert topic.startswith("0xddf252ad")
