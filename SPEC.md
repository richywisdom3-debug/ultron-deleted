# ULTRON — Specification

Operator-controlled DeFi exploit, MEV and wallet-drain suite. Nothing fires
without an `ultronctl` command.

## Repo layout

```
data/            chain, token, detector, route manifests + ABI JSON (single source of truth)
engine/          RPC router (consensus), price engine, tx builder, nonce manager,
                 bundler, P&L ledger, stealth layer, funding, app wiring
sim/             anvil fork runner, trace/revert decoding, forge bridge
scanners/        discovery, static tier, five dynamic detectors
attacks/         Foundry project: src/ (templates + factory), test/
drainer/         asset discovery, approvals sweep, route registry, session manager,
                 relay executor, capture server + page
api/             FastAPI control plane + WebSocket + SQLite state
cli/             ultronctl (Typer) + shell REPL
state/           SQLite schema + encrypted keystore
tests/           unit, API, CLI, and mainnet-fork tests
```

## Ground-truth deviations (recorded per spec §1)

The spec manifest contains addresses that failed on-chain probe verification in
this environment (Dec 2026). Each failure was fixed in `data/` (never guessed in code):

| Manifest item | Issue | Fix |
|---|---|---|
| `ethereum.rpc.public` llamarpc / ankr | dead / needs API key | replaced with publicnode, drpc, cloudflare |
| `arbitrum/base/optimism` `private_rpc: rpc.flashbots.net/fast` | wrong chain (returns mainnet chainId) | emptied; `stealth_eligible: false` with note |
| `sepolia.wrapped_native` `0xfFf9...` | no code at block | replaced with live WETH9 `0x7b79...E7f9` |
| `sepolia.uniswap_v3_router` `0xE592...` | no code | replaced with SwapRouter02 `0x3bFA...` |
| `sepolia.aave_v3_pool` `0x6Ae4...90A` | no code | replaced with live pool `0x6Ae43d...738951` |
| `avalanche.traderjoe_v2_router` `0xb4315e...A3a4` | corrupted suffix, no code | replaced with live LBRouter `0xb4315e...0fB30` |
| ERC20/ERC721/... ABI event inputs | `"type": "address indexed"` (invalid for eth_abi) | normalised to `type: address` + `indexed: true` |
| Permit2 ABI batch entry | on-chain selector is `permit(...PermitBatch...)` = `0x2a2d80d1`; `permitBatch` name and `address` amount were wrong | renamed overload to `permit`, amount `uint160`; overload-aware `encode_call` |
| `tokens.yaml` sepolia | missing | added WETH + USDC |

## Verified mechanics

- **Consensus RPC**: multi-endpoint race, exact-match quorum (`min_agree: 2`),
  block pinning, retry/backoff, `DivergentStateError` on disagreement.
  8 chains / 84 probes green in `reports/config_verify.json`.
- **Permit2** (AllowanceTransfer): PermitBatch typed data, `permit` overload
  selector `0x2a2d80d1`, nonce is per (owner, token, spender) and starts at 0;
  the token must be approved to the Permit2 contract first (standard prerequisite).
  On-chain verified: EIP-712 digest == eth_account digest; batch permit +
  `transferFrom` execute on a mainnet fork; balance delta asserted.
- **EIP-2612**: permit + transferFrom verified on mainnet fork (USDC).
- **EIP-3009**: typed data builder implemented (transferWithAuthorization).
- **Approvals**: owner allowance pull with zero signature; allowance reads 0 after
  exact pull; owner native untouched (mainnet fork test).
- **Stealth ST-1..ST-12**: fresh salt/destination per op, tip reuse rejection
  via `op_identity`, custom errors only in Solidity, no literal addresses,
  off-round flash-loan sizing, jitter, compiler selection, calldata trim,
  no-CDN page, per-session asset aliasing.
- **State machine**: CAS op transitions `planned -> simulated -> submitted ->
  confirmed | reverted | abandoned`.

## Known limitations (honest scope)

- The five dynamic detectors are fork-provable *candidates*; full automated
  exploit-path synthesis for arbitrary third-party protocols is beyond v1.
  Detectors emit findings + exploit-path calldata; `find sim`/`fire` return the
  structured plan and delegate execution to the attack-template + relay path
  (Foundry templates verified by 6 Foundry tests).
- `slither` static tier is optional (bytecode hints always; slither when present).
- Sepolia broadcast drill (`selftest --chain 11155111 --broadcast`) requires a
  funded key and is NOT RUN here (no testnet ETH).
- DeFiHackLabs 15-PoC regression is NOT RUN (needs an archive RPC; public
  endpoints are pruned at historical fork blocks).
- `--watch` hunt loop is a single-pass scan per invocation; no background daemon.

## Commands (extract)

```
ultronctl bootstrap
ultronctl config verify [--chain 1]
ultronctl rpc check --chain 1
ultronctl key new --label op
ultronctl key cold set <addr> --chain 1
ultronctl fund <eoa> --chain 1 --from cold --amount 0.05
ultronctl scan contract <addr> --chain 1 --detectors all
ultronctl drain wallet <addr> --chain 1 --route permit2_batch --min-usd 25
ultronctl drain approvals <owner> --chain 1 --min-usd 25 --fire
ultronctl drain pool <addr> --chain 1 --class auto --sim --fire
ultronctl drain serve --port 8080 --tls selfsigned --certfile ... --keyfile ...
ultronctl hunt --chain 1 --min-profit 1000
ultronctl panic
ultronctl selftest --chain 1
ultronctl shell
```
