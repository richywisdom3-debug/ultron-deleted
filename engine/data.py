"""Manifest loader and schema validation. All chain addresses originate in data/."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from web3 import Web3

from engine.abi import load_abi_file, validate_abi_function
from engine.config import RuntimeConfig, load_runtime_config
from engine.errors import ConfigError, DataError

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_REQUIRED_CHAIN_KEYS = (
    "chain_id",
    "native",
    "wrapped_native",
    "multicall3",
    "permit2",
    "rpc",
    "stealth_eligible",
    "explorer",
    "venues",
    "block_time_s",
    "bundler",
    "flashloan_providers",
)


def require_address(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ADDRESS_RE.match(value):
        raise DataError(f"{label}: invalid address {value!r}")
    return Web3.to_checksum_address(value)


def _load_yaml(path: Path) -> dict:
    if not path.exists():
        raise DataError(f"missing data file: {path}")
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise DataError(f"invalid YAML {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise DataError(f"{path} must contain a mapping")
    return loaded


@dataclass(frozen=True)
class ChainConfig:
    name: str
    chain_id: int
    native_symbol: str
    native_decimals: int
    wrapped_native: str
    multicall3: str
    permit2: str
    rpc_public: tuple[str, ...]
    rpc_env: tuple[str, ...]
    private_rpc: tuple[str, ...]
    stealth_eligible: bool
    explorer_api: str
    explorer_key_env: str
    venues: dict[str, str]
    block_time_s: int
    bundler: dict[str, str]
    flashloan_providers: tuple[str, ...]
    sequencer_uptime: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False)

    def rpc_urls(self) -> list[str]:
        urls: list[str] = []
        for env_name in self.rpc_env:
            value = os.environ.get(env_name, "").strip()
            if value:
                urls.append(value)
        urls.extend(self.rpc_public)
        return _dedupe(urls)

    def private_urls(self) -> list[str]:
        urls: list[str] = []
        env_private = os.environ.get(f"ULTRON_PRIVATE_RPC_{self.chain_id}", "").strip()
        if env_private:
            urls.append(env_private)
        urls.extend(self.private_rpc)
        return _dedupe(urls)

    def venue(self, name: str) -> str:
        try:
            return self.venues[name]
        except KeyError as exc:
            raise DataError(f"{self.name}: venue {name!r} not declared in data/chains.yaml") from exc


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


@dataclass(frozen=True)
class TokenConfig:
    symbol: str
    address: str
    decimals: int


class DataRepository:
    def __init__(self, runtime: RuntimeConfig | None = None):
        self.runtime = runtime or load_runtime_config()
        self.root = self.runtime.data_dir
        self._chains: dict[int, ChainConfig] | None = None
        self._constants: dict | None = None
        self._tokens: dict[int, list[TokenConfig]] | None = None
        self._detectors: dict | None = None
        self._routes: dict | None = None
        self._abi_cache: dict[str, list[dict]] = {}

    # ---- raw documents ----
    @property
    def chains(self) -> dict[int, ChainConfig]:
        if self._chains is None:
            self._chains = self._load_chains()
        return self._chains

    @property
    def constants(self) -> dict:
        if self._constants is None:
            self._constants = _load_yaml(self.root / "constants.yaml")
            self._validate_constants(self._constants)
        return self._constants

    @property
    def detectors(self) -> dict:
        if self._detectors is None:
            self._detectors = _load_yaml(self.root / "detectors.yaml")
        return self._detectors

    @property
    def routes(self) -> dict:
        if self._routes is None:
            raw = _load_yaml(self.root / "routes.yaml")
            if "routes" not in raw or not isinstance(raw["routes"], dict):
                raise DataError("data/routes.yaml must define a routes mapping")
            self._routes = raw["routes"]
        return self._routes

    @property
    def tokens(self) -> dict[int, list[TokenConfig]]:
        if self._tokens is None:
            self._tokens = self._load_tokens()
        return self._tokens

    # ---- loading/validation ----
    def _load_chains(self) -> dict[int, ChainConfig]:
        raw = _load_yaml(self.root / "chains.yaml")
        if not raw:
            raise DataError("data/chains.yaml is empty")
        result: dict[int, ChainConfig] = {}
        ids: set[int] = set()
        for name, cfg in raw.items():
            if not isinstance(cfg, dict):
                raise DataError(f"chain {name}: must be a mapping")
            missing = [k for k in _REQUIRED_CHAIN_KEYS if k not in cfg]
            if missing:
                raise ConfigError(f"chain {name}: missing keys {missing}")
            chain_id = cfg["chain_id"]
            if not isinstance(chain_id, int) or chain_id <= 0:
                raise DataError(f"chain {name}: invalid chain_id {chain_id!r}")
            if chain_id in ids:
                raise DataError(f"chain {name}: duplicate chain_id {chain_id}")
            ids.add(chain_id)
            native = cfg["native"]
            if not isinstance(native, dict) or "symbol" not in native or "decimals" not in native:
                raise DataError(f"chain {name}: invalid native currency")
            rpc = cfg["rpc"]
            if not isinstance(rpc, dict):
                raise DataError(f"chain {name}: rpc must be a mapping")
            public = rpc.get("public") or []
            env_names = rpc.get("env") or []
            if not public and not env_names:
                raise DataError(f"chain {name}: no RPC endpoints declared")
            private = cfg.get("private_rpc") or []
            if not isinstance(public, list) or not isinstance(private, list):
                raise DataError(f"chain {name}: RPC lists must be arrays")
            for url in [*public, *private]:
                if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                    raise DataError(f"chain {name}: invalid RPC URL {url!r}")
            venues_raw = cfg["venues"]
            if not isinstance(venues_raw, dict):
                raise DataError(f"chain {name}: venues must be a mapping")
            venues = {
                k: require_address(v, f"{name}.venues.{k}") for k, v in venues_raw.items()
            }
            explorer = cfg["explorer"]
            if not isinstance(explorer, dict) or "api" not in explorer or "key_env" not in explorer:
                raise DataError(f"chain {name}: invalid explorer block")
            bundler = cfg["bundler"]
            if not isinstance(bundler, dict):
                raise DataError(f"chain {name}: bundler must be a mapping")
            providers = cfg["flashloan_providers"]
            if not isinstance(providers, list) or not all(isinstance(p, str) for p in providers):
                raise DataError(f"chain {name}: flashloan_providers must be strings")
            seq = cfg.get("sequencer_uptime")
            seq_addr = require_address(seq, f"{name}.sequencer_uptime") if seq else None
            result[chain_id] = ChainConfig(
                name=name,
                chain_id=chain_id,
                native_symbol=str(native["symbol"]),
                native_decimals=int(native["decimals"]),
                wrapped_native=require_address(cfg["wrapped_native"], f"{name}.wrapped_native"),
                multicall3=require_address(cfg["multicall3"], f"{name}.multicall3"),
                permit2=require_address(cfg["permit2"], f"{name}.permit2"),
                rpc_public=tuple(public),
                rpc_env=tuple(env_names),
                private_rpc=tuple(private),
                stealth_eligible=bool(cfg["stealth_eligible"]),
                explorer_api=str(explorer["api"]),
                explorer_key_env=str(explorer["key_env"]),
                venues=venues,
                block_time_s=int(cfg["block_time_s"]),
                bundler={k: str(v) for k, v in bundler.items()},
                flashloan_providers=tuple(providers),
                sequencer_uptime=seq_addr,
                raw=cfg,
            )
        return result

    def _validate_constants(self, data: dict) -> None:
        for section, keys in {
            "rpc": ("min_agree", "retries", "backoff_ms", "timeout_s", "stale_block_max_s"),
            "price": ("chainlink_max_staleness_s", "usd_decimals"),
            "sim": ("anvil_binary", "max_block_age_for_fire"),
            "tx": ("gas_limit_multiplier", "tx_timeout_s", "confirmations"),
            "profit": ("min_profit_usd_default", "min_profit_pct"),
            "scanner": ("deploy_window_blocks", "max_contracts_per_run", "min_confidence"),
            "drain": ("min_asset_usd", "session_idle_timeout_s"),
            "api": ("bind", "port"),
            "stealth": ("public_mempool_allowed",),
        }.items():
            if section not in data or not isinstance(data[section], dict):
                raise ConfigError(f"constants.yaml: missing section {section}")
            missing = [k for k in keys if k not in data[section]]
            if missing:
                raise ConfigError(f"constants.yaml: {section} missing {missing}")
        if int(data["rpc"]["min_agree"]) < 2:
            raise ConfigError("constants.yaml: rpc.min_agree must be >= 2")
        if len(data["rpc"]["backoff_ms"]) < int(data["rpc"]["retries"]):
            raise ConfigError("constants.yaml: backoff_ms must cover retries")

    def _load_tokens(self) -> dict[int, list[TokenConfig]]:
        raw = _load_yaml(self.root / "tokens.yaml")
        by_name = {cfg.name: cid for cid, cfg in self.chains.items()}
        result: dict[int, list[TokenConfig]] = {}
        for chain_name, entries in raw.items():
            if chain_name not in by_name:
                raise DataError(f"tokens.yaml: unknown chain {chain_name!r}")
            if not isinstance(entries, list):
                raise DataError(f"tokens.yaml: {chain_name} must be a list")
            parsed: list[TokenConfig] = []
            seen: set[str] = set()
            for entry in entries:
                if not isinstance(entry, dict):
                    raise DataError(f"tokens.yaml: invalid entry on {chain_name}")
                for key in ("symbol", "address", "decimals"):
                    if key not in entry:
                        raise DataError(f"tokens.yaml: {chain_name} entry missing {key}")
                addr = require_address(entry["address"], f"tokens.{chain_name}.{entry['symbol']}")
                if addr in seen:
                    raise DataError(f"tokens.yaml: duplicate token {addr} on {chain_name}")
                seen.add(addr)
                parsed.append(TokenConfig(str(entry["symbol"]), addr, int(entry["decimals"])))
            result[by_name[chain_name]] = parsed
        return result

    # ---- lookup helpers ----
    def chain(self, chain: str | int) -> ChainConfig:
        if isinstance(chain, int) or (isinstance(chain, str) and chain.isdigit()):
            cid = int(chain)
            if cid not in self.chains:
                raise DataError(f"unknown chain id {cid}")
            return self.chains[cid]
        for cfg in self.chains.values():
            if cfg.name == chain:
                return cfg
        raise DataError(f"unknown chain {chain!r}")

    def chain_list(self) -> list[ChainConfig]:
        return sorted(self.chains.values(), key=lambda c: c.chain_id)

    def token_list(self, chain_id: int) -> list[TokenConfig]:
        return list(self.tokens.get(chain_id, []))

    def find_token(self, chain_id: int, symbol_or_address: str) -> TokenConfig | None:
        want = symbol_or_address.lower()
        for token in self.token_list(chain_id):
            if token.symbol.lower() == want or token.address.lower() == want:
                return token
        return None

    def abi(self, name: str) -> list[dict]:
        if name not in self._abi_cache:
            path = self.root / "abi" / f"{name}.json"
            if not path.exists():
                raise DataError(f"missing ABI file: {path}")
            self._abi_cache[name] = load_abi_file(path)
        return self._abi_cache[name]

    def abi_names(self) -> list[str]:
        return sorted(path.stem for path in (self.root / "abi").glob("*.json"))

    def address_records(self, chain_id: int) -> list[tuple[str, str]]:
        """Every address declared for a chain: chain fields, venues, tokens and feeds."""
        chain = self.chain(chain_id)
        records: list[tuple[str, str]] = [
            ("wrapped_native", chain.wrapped_native),
            ("multicall3", chain.multicall3),
            ("permit2", chain.permit2),
        ]
        if chain.sequencer_uptime:
            records.append(("sequencer_uptime", chain.sequencer_uptime))
        records.extend((f"venue:{k}", v) for k, v in sorted(chain.venues.items()))
        records.extend((f"token:{t.symbol}", t.address) for t in self.token_list(chain_id))
        return records

    def validate_abi_inventory(self) -> dict[str, str]:
        required = {
            "ERC20", "ERC721", "ERC1155", "Permit2", "QuoterV2", "UniswapV2Pair",
            "UniswapV2Factory", "UniswapV2Router", "UniswapV3Pool", "UniswapV3Factory",
            "AaveV3Pool", "AaveV3FlashLoan", "BalancerVault", "ChainlinkAggregatorV3",
            "CompoundComptroller", "cToken", "CurvePool", "Multicall3",
        }
        names = set(self.abi_names())
        missing = sorted(required - names)
        if missing:
            raise DataError(f"missing required ABIs: {missing}")
        status: dict[str, str] = {}
        for name in self.abi_names():
            abi = self.abi(name)
            functions = [x for x in abi if x.get("type") == "function"]
            if not functions:
                raise DataError(f"ABI {name} has no functions")
            for function in functions:
                validate_abi_function(function)
            status[name] = f"ok:{functions[0]['name']}"
        return status

    def chain_by_name(self, name: str) -> ChainConfig:
        return self.chain(name)
