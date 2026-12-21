"""Approvals sweep (T11) on an ephemeral mainnet fork.

Owner approves the operator on WETH; `drain approvals` finds the allowance,
pulls it with no signature and no page, allowance reads zero afterwards and the
owner's native balance is untouched by the pull itself.
"""
from __future__ import annotations

import pytest
from eth_account import Account
from eth_abi import encode as abi_encode, decode as abi_decode

from engine.abi import encode_call
from engine.data import DataRepository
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
    import httpx
    block = int(httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []},
                           timeout=10).json()["result"], 16)
    f = AnvilFork(chain, url, block)
    f.start()
    yield f
    f.stop()


def _balance_of(fork, repo, token: str, who: str) -> int:
    data = "0x" + encode_call(repo.abi("ERC20"), "balanceOf", [who]).hex()
    raw = fork.call(token, data)
    return int(abi_decode(["uint256"], bytes.fromhex(raw[2:]))[0])


def _allowance(fork, repo, token: str, owner: str, spender: str) -> int:
    data = "0x" + encode_call(repo.abi("ERC20"), "allowance", [owner, spender]).hex()
    raw = fork.call(token, data)
    return int(abi_decode(["uint256"], bytes.fromhex(raw[2:]))[0])


def test_t11_approvals_pull_with_zero_signature(fork):
    repo = DataRepository()
    chain = repo.chain(1)
    weth = chain.wrapped_native
    owner = Account.create()
    operator = Account.create()
    # wrap ETH and approve the operator
    fork.set_balance(owner.address, 100 * 10**18)
    fork.impersonate(owner.address)
    fork.receipt(fork.rpc("eth_sendTransaction", [{"from": owner.address, "to": weth,
                                                   "data": "0xd0e30db0", "value": hex(10**18)}]))
    approve_data = "0x" + encode_call(repo.abi("ERC20"), "approve", [operator.address, 10**18]).hex()
    fork.receipt(fork.rpc("eth_sendTransaction", [{"from": owner.address, "to": weth, "data": approve_data}]))
    fork.stop_impersonating(owner.address)
    owner_native_before = fork.balance(owner.address)

    assert _allowance(fork, repo, weth, owner.address, operator.address) == 10**18
    # the "sweep" finds the allowance (via the sweep's read path)
    from drainer.approvals import ApprovalsSweep

    class ForkRouter:
        def __init__(self, chain_cfg):
            self.chain = chain_cfg

        def eth_call(self, to, data, block=None, **kw):
            return fork.call(to, data)

        def get_code(self, address, block=None):
            return fork.code(address)

        def get_logs(self, flt, block=None):
            return []

        def latest_block_number(self):
            return int(fork.rpc("eth_blockNumber", []), 16)

    sweep = ApprovalsSweep(repo, ForkRouter(chain), None, operator.address)
    found = sweep._allowance(weth, owner.address, operator.address, 0)
    assert found == 10**18
    assert sweep.classify(found) == "pullable"

    # pull with zero signature (transferFrom by operator)
    pull_data = "0x" + encode_call(repo.abi("ERC20"), "transferFrom",
                                   [owner.address, operator.address, 10**18]).hex()
    fork.set_balance(operator.address, 10**18)
    receipt = fork.send_impersonated(operator.address, weth, pull_data)
    assert receipt["status"] in ("0x1", 1)

    assert _balance_of(fork, repo, weth, operator.address) == 10**18
    assert _balance_of(fork, repo, weth, owner.address) == 0
    assert _allowance(fork, repo, weth, owner.address, operator.address) == 0
    assert fork.balance(owner.address) == owner_native_before


def test_t11_operator_allowance_zero_after_pull(fork):
    """Zero-after invariant: an exact pull leaves zero allowance."""
    repo = DataRepository()
    chain = repo.chain(1)
    weth = chain.wrapped_native
    owner = Account.create()
    operator = Account.create()
    fork.set_balance(owner.address, 100 * 10**18)
    fork.impersonate(owner.address)
    fork.receipt(fork.rpc("eth_sendTransaction", [{"from": owner.address, "to": weth,
                                                   "data": "0xd0e30db0", "value": hex(5 * 10**17)}]))
    approve_data = "0x" + encode_call(repo.abi("ERC20"), "approve", [operator.address, 5 * 10**17]).hex()
    fork.receipt(fork.rpc("eth_sendTransaction", [{"from": owner.address, "to": weth, "data": approve_data}]))
    fork.stop_impersonating(owner.address)
    pull_data = "0x" + encode_call(repo.abi("ERC20"), "transferFrom",
                                   [owner.address, operator.address, 5 * 10**17]).hex()
    fork.set_balance(operator.address, 10**18)
    fork.send_impersonated(operator.address, weth, pull_data)
    assert _allowance(fork, repo, weth, owner.address, operator.address) == 0
