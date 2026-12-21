"""Price engine.

Order of resolution for an asset's USD price:
1. Uniswap V3 QuoterV2 eth_call against WETH/USDC routes (primary).
2. Chainlink aggregator with freshness (max staleness) and sequencer uptime check.
3. Uniswap V2 reserves spot price (fallback, low quality).
4. Stablecoin peg heuristic for the chain's declared stable tokens.

Every price carries its source.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from engine.abi import encode_call, decode_return
from engine.data import ChainConfig, DataRepository
from engine.errors import DataError, RpcError
from engine.rpc.router import RpcRouter

STABLES = {"USDC", "USDT", "DAI", "BUSD", "USDC.E", "USDBC", "LUSD", "FRAX"}
_QUOTER_FEES = (500, 3000, 10000)
_CHAINLINK_ABI = "ChainlinkAggregatorV3"


@dataclass
class PriceQuote:
    asset: str
    price_usd: float
    source: str
    block: int | None = None
    fetched_at: float = 0.0

    def as_dict(self) -> dict:
        return {"asset": self.asset, "price_usd": self.price_usd, "source": self.source,
                "block": self.block, "fetched_at": self.fetched_at}


class PriceEngine:
    def __init__(self, repo: DataRepository, router: RpcRouter, store: Any | None = None):
        self.repo = repo
        self.router = router
        self.chain: ChainConfig = router.chain
        self.constants = repo.constants
        self.store = store
        self._eth_usd: PriceQuote | None = None
        self._eth_usd_block: int | None = None

    # ---- chainlink ----
    def chainlink_quote(self, feed: str) -> PriceQuote:
        data = "0x" + encode_call(self.repo.abi(_CHAINLINK_ABI), "latestRoundData", []).hex()
        raw = self.router.eth_call(feed, data)
        _, answer, _, updated_at, _ = decode_return(
            self.repo.abi(_CHAINLINK_ABI), "latestRoundData", bytes.fromhex(raw[2:])
        )
        if answer <= 0:
            raise DataError(f"chainlink feed {feed} returned non-positive answer {answer}")
        max_staleness = int(self.constants["price"]["chainlink_max_staleness_s"])
        age = int(time.time()) - int(updated_at)
        if int(updated_at) == 0 or age > max_staleness:
            raise DataError(f"chainlink feed {feed} stale: updated {age}s ago (max {max_staleness}s)")
        if self.chain.sequencer_uptime:
            self._check_sequencer_uptime()
        dec_data = "0x" + encode_call(self.repo.abi(_CHAINLINK_ABI), "decimals", []).hex()
        dec_raw = self.router.eth_call(feed, dec_data)
        decimals = int(decode_return(self.repo.abi(_CHAINLINK_ABI), "decimals", bytes.fromhex(dec_raw[2:]))[0])
        return PriceQuote(self.chain.native_symbol, float(answer) / (10 ** decimals), f"chainlink:{feed}",
                          block=self.router.latest_block_number(), fetched_at=time.time())

    def _check_sequencer_uptime(self) -> None:
        feed = self.chain.sequencer_uptime
        data = "0x" + encode_call(self.repo.abi(_CHAINLINK_ABI), "latestRoundData", []).hex()
        raw = self.router.eth_call(feed, data)
        _, answer, _, updated_at, _ = decode_return(
            self.repo.abi(_CHAINLINK_ABI), "latestRoundData", bytes.fromhex(raw[2:])
        )
        if int(answer) != 0:
            raise DataError(f"chainlink sequencer uptime feed reports down (answer={answer})")
        if int(updated_at) == 0:
            raise DataError("chainlink sequencer uptime feed has not been updated")

    # ---- quoter / v2 ----
    def _quoter_price(self, token: str, decimals: int, quote_addr: str,
                      quote_decimals: int) -> PriceQuote | None:
        try:
            quoter = self.chain.venue("uniswap_v3_quoter")
        except DataError:
            return None
        amount_in = 10 ** decimals
        for fee in _QUOTER_FEES:
            try:
                data = "0x" + encode_call(
                    self.repo.abi("QuoterV2"), "quoteExactInputSingle",
                    [{"tokenIn": token, "tokenOut": quote_addr, "amountIn": amount_in,
                      "fee": fee, "sqrtPriceLimitX96": 0}],
                ).hex()
                raw = self.router.eth_call(quoter, data)
                out = decode_return(self.repo.abi("QuoterV2"), "quoteExactInputSingle",
                                    bytes.fromhex(raw[2:]))[0]
            except Exception:
                continue
            if out and out > 0:
                price = (out / (10 ** quote_decimals)) / (amount_in / (10 ** decimals))
                if price > 0:
                    return PriceQuote(token, price, f"uniswap_v3_quoter:{fee}",
                                      block=self.router.latest_block_number(), fetched_at=time.time())
        return None

    def _v2_reserves_price(self, token: str, decimals: int, quote_addr: str,
                           quote_decimals: int) -> PriceQuote | None:
        factory = None
        for name in ("uniswap_v2_factory", "quickswap_v2_factory", "pancakeswap_v2_factory"):
            if name in self.chain.venues:
                factory = self.chain.venues[name]
                break
        if factory is None:
            return None
        try:
            data = "0x" + encode_call(self.repo.abi("UniswapV2Factory"), "getPair", [token, quote_addr]).hex()
            raw = self.router.eth_call(factory, data)
            pair = decode_return(self.repo.abi("UniswapV2Factory"), "getPair", bytes.fromhex(raw[2:]))[0]
            if int(pair, 16) == 0:
                return None
            res_raw = self.router.eth_call(
                pair, "0x" + encode_call(self.repo.abi("UniswapV2Pair"), "getReserves", []).hex()
            )
            reserve0, reserve1, _ = decode_return(
                self.repo.abi("UniswapV2Pair"), "getReserves", bytes.fromhex(res_raw[2:])
            )
            t0_raw = self.router.eth_call(
                pair, "0x" + encode_call(self.repo.abi("UniswapV2Pair"), "token0", []).hex()
            )
            token0 = decode_return(self.repo.abi("UniswapV2Pair"), "token0", bytes.fromhex(t0_raw[2:]))[0]
        except Exception:
            return None
        if token0.lower() == token.lower():
            reserve_token, reserve_quote = reserve0, reserve1
        else:
            reserve_token, reserve_quote = reserve1, reserve0
        if reserve_token == 0:
            return None
        price = (reserve_quote / (10 ** quote_decimals)) / (reserve_token / (10 ** decimals))
        return PriceQuote(token, price, f"uniswap_v2_reserves:{pair}",
                          block=self.router.latest_block_number(), fetched_at=time.time())

    def _stable_address(self) -> str | None:
        for t in self.repo.token_list(self.chain.chain_id):
            if t.symbol.upper() == "USDC":
                return t.address
        return None

    def _is_stable(self, address: str, symbol: str | None) -> bool:
        if symbol and symbol.upper() in STABLES:
            return True
        for t in self.repo.token_list(self.chain.chain_id):
            if t.address.lower() == address.lower() and t.symbol.upper() in STABLES:
                return True
        return False

    def eth_usd(self) -> PriceQuote:
        head = self.router.latest_block_number()
        if self._eth_usd is not None and self._eth_usd_block == head:
            return self._eth_usd
        try:
            quote = self.chainlink_quote(self.chain.venue("chainlink_eth_usd"))
            self._eth_usd, self._eth_usd_block = quote, head
            if self.store:
                self.store.cache_price(self.chain.chain_id, quote.asset, quote.price_usd, quote.source)
            return quote
        except (DataError, RpcError, KeyError):
            self._eth_usd = None
        stable = self._stable_address()
        wrapped = self.chain.wrapped_native
        if stable:
            quote = self._quoter_price(wrapped, 18, stable, 6) or self._v2_reserves_price(wrapped, 18, stable, 6)
            if quote:
                quote.asset = self.chain.native_symbol
                self._eth_usd, self._eth_usd_block = quote, head
                return quote
        raise DataError(f"{self.chain.name}: no usable native/USD source")

    def usd(self, token_address: str, decimals: int, symbol: str | None = None) -> PriceQuote:
        addr = token_address.lower()
        if self._is_stable(addr, symbol):
            return PriceQuote(addr, 1.0, "stable_peg", block=self.router.latest_block_number(),
                              fetched_at=time.time())
        if addr == self.chain.wrapped_native.lower():
            return self.eth_usd()
        stable = self._stable_address()
        if stable and addr != stable.lower():
            q = self._quoter_price(token_address, decimals, stable, 6) or \
                self._v2_reserves_price(token_address, decimals, stable, 6)
            if q:
                return q
        q = self._quoter_price(token_address, decimals, self.chain.wrapped_native, 18) or \
            self._v2_reserves_price(token_address, decimals, self.chain.wrapped_native, 18)
        if q is not None:
            eth_usd = self.eth_usd().price_usd
            q.price_usd *= eth_usd
            q.source = f"{q.source} * eth_usd"
            return q
        raise DataError(f"{self.chain.name}: no price source for {symbol or token_address}")

    def amount_to_usd(self, token_address: str, amount: int, decimals: int,
                      symbol: str | None = None) -> float:
        return (amount / (10 ** decimals)) * self.usd(token_address, decimals, symbol).price_usd

    def usd_to_amount(self, token_address: str, usd_value: float, decimals: int,
                      symbol: str | None = None) -> int:
        quote = self.usd(token_address, decimals, symbol)
        if quote.price_usd <= 0:
            raise DataError("non-positive price")
        return int((usd_value / quote.price_usd) * (10 ** decimals))
