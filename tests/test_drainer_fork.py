"""End-to-end drainer fork test on an ephemeral anvil mainnet fork.

Covers: victim with WETH, real Permit2 batch signature, payload hash equals
the independent EIP-712 digest, relay calldata executed on the fork, balance
delta asserted. Plus the pre-existing allowance pull (T11-style).
"""
from __future__ import annotations

import os

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data, _hash_eip191_message
from eth_abi import decode as abi_decode, encode as abi_encode
from eth_utils import keccak

from drainer.routes.registry import RouteRegistry, typed_data_hash
from engine.abi import encode_call
from engine.data import DataRepository
from engine.rpc.router import RouterPool
from sim.fork import AnvilFork

RPC_URL = "https://ethereum-rpc.publicnode.com"


def _rpc_or_skip() -> str:
    try:
        import httpx
        r = httpx.post(RPC_URL, json={"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}, timeout=8)
        if r.status_code == 200 and r.json().get("result"):
            return RPC_URL
    except Exception:
        pass
    pytest.skip("mainnet RPC unreachable")


@pytest.fixture(scope="module")
def fork():
    url = _rpc_or_skip()
    repo = DataRepository()
    chain = repo.chain(1)
    pool = RouterPool(repo)
    try:
        block = pool.for_chain(1).latest_block_number()
    except Exception as exc:
        pool.close()
        pytest.skip(f"latest block unavailable: {exc}")
    pool.close()
    f = AnvilFork(chain, url, block)
    f.start()
    yield f
    f.stop()


def _wrap_eth(fork, victim: str, amount: int, weth: str, approve_permit2: bool = False):
    """Victim wraps ETH: impersonate, deposit() into WETH. Optionally approves
    Permit2 on the token (standard Permit2 prerequisite - the token allowance)."""
    fork.set_balance(victim, amount + 10**18)
    fork.impersonate(victim)
    tx_hash = fork.rpc("eth_sendTransaction", [{"from": victim, "to": weth,
                                                "data": "0xd0e30db0",
                                                "value": hex(amount)}])
    receipt = fork.receipt(tx_hash)
    if approve_permit2:
        repo = DataRepository()
        permit2 = repo.chain(1).permit2
        approve_data = "0x" + encode_call(repo.abi("ERC20"), "approve",
                                          [permit2, 2**256 - 1]).hex()
        receipt = fork.receipt(fork.rpc("eth_sendTransaction", [
            {"from": victim, "to": weth, "data": approve_data}
        ]))
    fork.stop_impersonating(victim)
    assert receipt["status"] in ("0x1", 1)


def _balance_of(fork, token: str, who: str) -> int:
    data = "0x" + encode_call(DataRepository().abi("ERC20"), "balanceOf", [who]).hex()
    raw = fork.call(token, data)
    return int(abi_decode(["uint256"], bytes.fromhex(raw[2:]))[0])


def test_permit2_batch_real_signature_and_execution(fork):
    repo = DataRepository()
    chain = repo.chain(1)
    weth = chain.wrapped_native
    registry = RouteRegistry(repo, chain)

    victim = Account.create()
    operator = Account.create()
    _wrap_eth(fork, victim.address, 10**18, weth, approve_permit2=True)

    assets = [{"address": weth, "symbol": "WETH", "decimals": 18,
               "balance": str(10**18)}]
    payload = registry.permit2_batch_payload(victim.address, assets, operator.address)

    # 1. hash vector: our recomputation from the payload JSON equals eth_account's digest
    independent = "0x" + _hash_eip191_message(encode_typed_data(full_message=payload)).hex()
    assert typed_data_hash(payload) == independent

    # 2. victim signs the typed data
    signed = victim.sign_typed_data(full_message=payload)
    signature = "0x" + bytes(signed.signature).hex()

    # 3. relay calldata built by the registry
    calls = registry.relay_calls("permit2_batch", victim.address, assets, operator.address, signature=signature)
    assert len(calls) == 2  # permitBatch + transferFrom

    # 4. execute on the fork as the operator (impersonated)
    fork.set_balance(operator.address, 10**18)
    for call in calls:
        receipt = fork.send_impersonated(operator.address, call["to"], call["data"])
        assert receipt["status"] in ("0x1", 1), f"call failed: {call['to']} {call['data'][:10]}"

    # 5. balance delta asserted
    assert _balance_of(fork, weth, operator.address) == 10**18
    assert _balance_of(fork, weth, victim.address) == 0


def test_pre_existing_allowance_pull(fork):
    """Operator pulls an existing allowance with no signature (T11-style)."""
    repo = DataRepository()
    chain = repo.chain(1)
    weth = chain.wrapped_native
    registry = RouteRegistry(repo, chain)

    victim = Account.create()
    operator = Account.create()
    _wrap_eth(fork, victim.address, 5 * 10**17, weth)

    # victim approves the operator
    fork.impersonate(victim.address)
    approve_data = "0x" + encode_call(repo.abi("ERC20"), "approve", [operator.address, 10**30]).hex()
    receipt = fork.receipt(fork.rpc("eth_sendTransaction", [{"from": victim.address, "to": weth, "data": approve_data}]))
    fork.stop_impersonating(victim.address)
    assert receipt["status"] in ("0x1", 1)

    assets = [{"address": weth, "symbol": "WETH", "decimals": 18, "balance": str(5 * 10**17)}]
    calls = registry.relay_calls("pre_existing", victim.address, assets, operator.address)
    assert len(calls) == 1
    fork.set_balance(operator.address, 10**18)
    receipt = fork.send_impersonated(operator.address, calls[0]["to"], calls[0]["data"])
    assert receipt["status"] in ("0x1", 1)
    assert _balance_of(fork, weth, operator.address) == 5 * 10**17
    # allowance consumed (exact-amount pull)
    allow_data = "0x" + encode_call(repo.abi("ERC20"), "allowance", [victim.address, operator.address]).hex()
    raw = fork.call(weth, allow_data)
    remaining = int(abi_decode(["uint256"], bytes.fromhex(raw[2:]))[0])
    assert remaining == 10**30 - 5 * 10**17


def test_eip2612_permit_and_pull(fork):
    """Victim signs EIP-2612 permit (USDC); operator executes permit + transferFrom."""
    from eth_abi import encode as abi_encode
    from eth_utils import keccak
    repo = DataRepository()
    chain = repo.chain(1)
    usdc = [t.address for t in repo.token_list(1) if t.symbol == "USDC"][0]
    registry = RouteRegistry(repo, chain)
    victim = Account.create()
    operator = Account.create()
    amount = 3 * 10**6  # 3 USDC
    # USDC balance mapping lives at storage slot 9 on mainnet
    slot = keccak(abi_encode(["address", "uint256"], [victim.address, 9]))
    fork.set_storage(usdc, "0x" + slot.hex(), amount)
    assert _balance_of(fork, usdc, victim.address) == amount

    assets = [{"address": usdc, "symbol": "USDC", "decimals": 6, "balance": str(amount),
               "name": "USD Coin", "version": "2", "nonce": 0}]
    payload = registry.build_typed_data("eip2612", victim.address, assets, operator.address)
    signed = victim.sign_typed_data(full_message=payload)
    signature = "0x" + bytes(signed.signature).hex()
    calls = registry.relay_calls("eip2612", victim.address, assets, operator.address, signature=signature)
    assert len(calls) == 2
    fork.set_balance(operator.address, 10**18)
    for call in calls:
        receipt = fork.send_impersonated(operator.address, call["to"], call["data"])
        assert receipt["status"] in ("0x1", 1), f"call failed: {call['data'][:10]}"
    assert _balance_of(fork, usdc, operator.address) == amount
    assert _balance_of(fork, usdc, victim.address) == 0
