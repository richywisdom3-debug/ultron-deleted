# ULTRON

Operator-controlled DeFi exploit, MEV execution and wallet-drain suite for Kali Linux.

- **A. Smart contract exploit bots** — discovery + five dynamic detectors
  (reentrancy, access control, accounting, pricing, liquidity) with fork proof.
- **B. Crypto drainers** — wallet signature capture through a self-hosted page
  (`window.ethereum` / EIP-1193 only, no CDN, no third-party call), permit2
  batch/single, EIP-2612, EIP-3009, Seaport, setApprovalForAll, native ETH,
  and pre-existing allowance pulls (no signature, no page).
- **C. DeFi exploit operations** — flash-loan templates (Balancer / Aave V3 /
  Uniswap V3) with profit guard, sweep and selfdestruct.

The operator is the only trigger. Nothing fires without an `ultronctl` command.

## Requirements

- Python 3.11+
- Foundry (`forge`, `anvil`, `cast`) on PATH or in `~/.foundry/bin`
- `slither` optional

## Install

```bash
pip install -e .            # or pipx install -e .
ultronctl bootstrap
ultronctl config verify     # must exit 0 before any exploit work
```

## Environment variables

| Variable | Purpose |
|---|---|
| `ULTRON_HOME` | data root (default `~/.local/share/ultron`) |
| `ULTRON_STATE_DB` | override sqlite path |
| `ULTRON_KEYSTORE_PASSWORD` | keystore passphrase (non-interactive use) |
| `ULTRON_RPC_ETH_1..3` | optional extra Ethereum RPCs |
| `ULTRON_RPC_ARB_1..2`, `ULTRON_RPC_BASE_*`, `ULTRON_RPC_OP_*`, `ULTRON_RPC_POLY_*`, `ULTRON_RPC_BSC_*`, `ULTRON_RPC_AVAX_*`, `ULTRON_RPC_SEP_*` | per-chain RPCs |
| `ETHERSCAN_KEY`, `ARBISCAN_KEY`, ... | explorer API keys (optional) |

## Testing

```bash
# unit + API + CLI (offline)
pytest tests --ignore=tests/test_drainer_fork.py --ignore=tests/test_approvals_fork.py

# foundry attack templates
cd attacks && forge test

# mainnet fork tests (needs a public mainnet RPC reachable)
pytest tests/test_drainer_fork.py tests/test_approvals_fork.py
```

Verified in this environment: 61 pytest tests pass; 6 Foundry tests pass.

## License

MIT
