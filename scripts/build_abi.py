"""Regenerate the canonical ABI inventory bundled in data/abi."""
from __future__ import annotations

import json
import pathlib
import re

OUT = pathlib.Path(__file__).resolve().parents[1] / "data" / "abi"
OUT.mkdir(parents=True, exist_ok=True)


def parse_param(text: str) -> dict:
    text = text.strip()
    m = re.match(r"^(.*?)(?:\s+([A-Za-z_][A-Za-z0-9_]*))?$", text)
    if not m:
        raise ValueError(text)
    return {"name": m.group(2) or "", "type": m.group(1).strip()}


def parse_params(text: str) -> list[dict]:
    text = text.strip()
    if not text:
        return []
    parts, depth, cur = [], 0, ""
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return [parse_param(p) for p in parts]


def fn(sig: str, outputs: str = "", mut: str = "nonpayable") -> dict:
    m = re.match(r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", sig.strip())
    if not m:
        raise ValueError(sig)
    return {
        "type": "function",
        "name": m.group(1),
        "stateMutability": mut,
        "inputs": parse_params(m.group(2)),
        "outputs": parse_params(outputs),
    }


def event(sig: str, indexed_names: tuple[str, ...] = ()) -> dict:
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", sig)
    if not m:
        raise ValueError(sig)
    params = parse_params(m.group(2))
    for p in params:
        p["indexed"] = p["name"] in indexed_names
    return {"type": "event", "name": m.group(1), "anonymous": False, "inputs": params}


def _component(field):
    return field if isinstance(field, dict) else parse_param(field)


def tup(name: str, fields: list) -> dict:
    return {"name": name, "type": "tuple", "components": [_component(f) for f in fields]}


def tuparr(name: str, fields: list) -> dict:
    return {"name": name, "type": "tuple[]", "components": [_component(f) for f in fields]}


def write(name: str, abis: list[dict]) -> None:
    (OUT / f"{name}.json").write_text(json.dumps(abis, indent=2) + "\n")


write("ERC20", [
    fn("name()", "string", "view"), fn("symbol()", "string", "view"),
    fn("decimals()", "uint8", "view"), fn("totalSupply()", "uint256", "view"),
    fn("balanceOf(address account)", "uint256", "view"),
    fn("allowance(address owner,address spender)", "uint256", "view"),
    fn("transfer(address to,uint256 amount)", "bool"),
    fn("approve(address spender,uint256 amount)", "bool"),
    fn("transferFrom(address from,address to,uint256 amount)", "bool"),
    fn("nonces(address owner)", "uint256", "view"),
    fn("DOMAIN_SEPARATOR()", "bytes32", "view"),
    fn("version()", "string", "view"),
    fn("permit(address owner,address spender,uint256 value,uint256 deadline,uint8 v,bytes32 r,bytes32 s)"),
    event("Transfer(address indexed from,address indexed to,uint256 value)", ("from", "to")),
    event("Approval(address indexed owner,address indexed spender,uint256 value)", ("owner", "spender")),
])

write("ERC721", [
    fn("name()", "string", "view"), fn("symbol()", "string", "view"),
    fn("tokenURI(uint256 tokenId)", "string", "view"),
    fn("ownerOf(uint256 tokenId)", "address", "view"),
    fn("balanceOf(address owner)", "uint256", "view"),
    fn("approve(address to,uint256 tokenId)"),
    fn("getApproved(uint256 tokenId)", "address", "view"),
    fn("setApprovalForAll(address operator,bool approved)"),
    fn("isApprovedForAll(address owner,address operator)", "bool", "view"),
    fn("transferFrom(address from,address to,uint256 tokenId)"),
    fn("safeTransferFrom(address from,address to,uint256 tokenId)"),
    fn("safeTransferFrom(address from,address to,uint256 tokenId,bytes data)"),
    event("Transfer(address indexed from,address indexed to,uint256 indexed tokenId)", ("from", "to", "tokenId")),
    event("Approval(address indexed owner,address indexed approved,uint256 indexed tokenId)", ("owner", "approved", "tokenId")),
    event("ApprovalForAll(address indexed owner,address indexed operator,bool approved)", ("owner", "operator")),
])

write("ERC1155", [
    fn("balanceOf(address account,uint256 id)", "uint256", "view"),
    fn("balanceOfBatch(address[] accounts,uint256[] ids)", "uint256[]", "view"),
    fn("setApprovalForAll(address operator,bool approved)"),
    fn("isApprovedForAll(address account,address operator)", "bool", "view"),
    fn("safeTransferFrom(address from,address to,uint256 id,uint256 amount,bytes data)"),
    fn("safeBatchTransferFrom(address from,address to,uint256[] ids,uint256[] amounts,bytes data)"),
    fn("uri(uint256 id)", "string", "view"),
    event("TransferSingle(address indexed operator,address indexed from,address indexed to,uint256 id,uint256 value)", ("operator", "from", "to")),
    event("TransferBatch(address indexed operator,address indexed from,address indexed to,uint256[] ids,uint256[] values)", ("operator", "from", "to")),
    event("ApprovalForAll(address indexed account,address indexed operator,bool approved)", ("account", "operator")),
])

permit_details = ["address token", "uint160 amount", "uint48 expiration", "uint48 nonce"]
permit_single_fields = [tup("details", permit_details), "address spender", "uint256 sigDeadline"]
permit_batch_fields = [tuparr("details", permit_details), "address spender", "uint256 sigDeadline"]
write("Permit2", [
    fn("DOMAIN_SEPARATOR()", "bytes32", "view"),
    fn("allowance(address owner,address token,address spender)", "uint160 amount,uint48 expiration,uint48 nonce", "view"),
    fn("nonceBitmap(address owner,uint256 wordPos)", "uint256", "view"),
    {"type": "function", "name": "permit", "stateMutability": "nonpayable",
     "inputs": [parse_param("address owner"), tup("permitSingle", permit_single_fields), parse_param("bytes signature")],
     "outputs": []},
    {"type": "function", "name": "permitBatch", "stateMutability": "nonpayable",
     "inputs": [parse_param("address owner"), tup("permitBatch", permit_batch_fields), parse_param("bytes signature")],
     "outputs": []},
    fn("transferFrom(address from,address to,uint160 amount,address token)"),
    fn("transferFrom(address from,address to,uint256 amount,address token)"),
    event("Permit(address indexed owner,address token,address indexed spender,uint160 amount,uint48 expiration)", ("owner", "spender")),
    event("UnorderedNonceInvalidation(address indexed owner,uint256 word,uint256 mask)", ("owner",)),
])

write("QuoterV2", [
    {"type": "function", "name": "quoteExactInputSingle", "stateMutability": "nonpayable",
     "inputs": [tup("params", ["address tokenIn", "address tokenOut", "uint256 amountIn", "uint24 fee", "uint160 sqrtPriceLimitX96"])],
     "outputs": [parse_param("uint256 amountOut"), parse_param("uint160 sqrtPriceX96After"),
                 parse_param("uint32 initializedTicksCrossed"), parse_param("uint256 gasEstimate")]},
    fn("quoteExactInput(bytes path,uint256 amountIn)",
       "uint256 amountOut,uint160 sqrtPriceX96After,uint32 initializedTicksCrossed,uint256 gasEstimate"),
])

write("UniswapV2Pair", [
    fn("getReserves()", "uint112 reserve0,uint112 reserve1,uint32 blockTimestampLast", "view"),
    fn("token0()", "address", "view"), fn("token1()", "address", "view"),
    fn("totalSupply()", "uint256", "view"), fn("balanceOf(address owner)", "uint256", "view"),
    fn("swap(uint256 amount0Out,uint256 amount1Out,address to,bytes data)"),
    fn("mint(address to)", "uint256 liquidity"),
    fn("burn(address to)", "uint256 amount0,uint256 amount1"),
    event("Sync(uint112 reserve0,uint112 reserve1)"),
    event("Swap(address indexed sender,uint256 amount0In,uint256 amount1In,uint256 amount0Out,uint256 amount1Out,address indexed to)"),
])

write("UniswapV2Factory", [
    fn("getPair(address tokenA,address tokenB)", "address pair", "view"),
    fn("allPairsLength()", "uint256", "view"),
    fn("allPairs(uint256 index)", "address pair", "view"),
    fn("createPair(address tokenA,address tokenB)", "address pair"),
    fn("feeTo()", "address", "view"),
])

write("UniswapV2Router", [
    fn("factory()", "address", "view"), fn("WETH()", "address", "view"),
    fn("getAmountsOut(uint256 amountIn,address[] path)", "uint256[] amounts", "view"),
    fn("getAmountsIn(uint256 amountOut,address[] path)", "uint256[] amounts", "view"),
    fn("swapExactTokensForTokens(uint256 amountIn,uint256 amountOutMin,address[] path,address to,uint256 deadline)", "uint256[] amounts"),
    fn("swapExactETHForTokens(uint256 amountOutMin,address[] path,address to,uint256 deadline)", "uint256[] amounts", "payable"),
    fn("swapExactTokensForETH(uint256 amountIn,uint256 amountOutMin,address[] path,address to,uint256 deadline)", "uint256[] amounts"),
    fn("addLiquidity(address tokenA,address tokenB,uint256 amountADesired,uint256 amountBDesired,uint256 amountAMin,uint256 amountBMin,address to,uint256 deadline)", "uint256 amountA,uint256 liquidity,uint256 amountB"),
])

write("UniswapV3Pool", [
    fn("slot0()", "uint160 sqrtPriceX96,int24 tick,uint16 observationIndex,uint16 observationCardinality,uint16 observationCardinalityNext,uint8 feeProtocol,bool unlocked", "view"),
    fn("token0()", "address", "view"), fn("token1()", "address", "view"),
    fn("fee()", "uint24", "view"), fn("liquidity()", "uint128", "view"),
    fn("factory()", "address", "view"),
    fn("observe(uint32[] secondsAgos)", "int56[] tickCumulatives,uint160[] secondsPerLiquidityCumulativeX128s", "view"),
    fn("swap(address recipient,bool zeroForOne,int256 amountSpecified,uint160 sqrtPriceLimitX96,bytes data)", "int256 amount0,int256 amount1"),
    event("Swap(address indexed sender,address indexed recipient,int256 amount0,int256 amount1,uint160 sqrtPriceX96,uint128 liquidity,int24 tick)"),
])

write("UniswapV3Factory", [
    fn("getPool(address tokenA,address tokenB,uint24 fee)", "address pool", "view"),
    fn("feeAmountTickSpacing(uint24 fee)", "int24", "view"),
    fn("owner()", "address", "view"),
])

write("AaveV3Pool", [
    fn("flashLoanSimple(address receiverAddress,address asset,uint256 amount,bytes params,uint16 referralCode)"),
    fn("flashLoan(address receiverAddress,address[] assets,uint256[] amounts,uint256[] interestRateModes,address onBehalfOf,bytes params,uint16 referralCode)"),
    fn("getReserveData(address asset)", "uint256 configuration,uint128 liquidityIndex,uint128 currentLiquidityRate,uint128 variableBorrowIndex,uint128 currentVariableBorrowRate,uint128 currentStableBorrowRate,uint40 lastUpdateTimestamp,uint16 id,address aTokenAddress,address stableDebtTokenAddress,address variableDebtTokenAddress,address interestRateStrategyAddress,uint128 accruedToTreasury,uint128 unbacked,uint128 isolationModeTotalDebt", "view"),
    fn("getUserAccountData(address user)", "uint256 totalCollateralBase,uint256 totalDebtBase,uint256 availableBorrowsBase,uint256 currentLiquidationThreshold,uint256 ltv,uint256 healthFactor", "view"),
    fn("supply(address asset,uint256 amount,address onBehalfOf,uint16 referralCode)"),
    fn("borrow(address asset,uint256 amount,uint256 interestRateMode,uint16 referralCode,address onBehalfOf)"),
    fn("repay(address asset,uint256 amount,uint256 interestRateMode,address onBehalfOf)", "uint256"),
    fn("withdraw(address asset,uint256 amount,address to)", "uint256"),
    event("FlashLoan(address indexed target,address initiator,address indexed asset,uint256 amount,uint8 interestRateMode,uint256 premium,uint16 referralCode)"),
])

write("AaveV3FlashLoan", [
    fn("executeOperation(address[] assets,uint256[] amounts,uint256[] interestRateModes,address initiator,bytes params)", "bool"),
    fn("flashLoanSimple(address receiverAddress,address asset,uint256 amount,bytes params,uint16 referralCode)"),
    fn("flashLoan(address receiverAddress,address[] assets,uint256[] amounts,uint256[] interestRateModes,address onBehalfOf,bytes params,uint16 referralCode)"),
])

write("BalancerVault", [
    fn("flashLoan(address recipient,address[] tokens,uint256[] amounts,bytes userData)"),
    fn("receiveFlashLoan(address[] tokens,uint256[] amounts,uint256[] feeAmounts,bytes userData)"),
    fn("getPoolTokens(bytes32 poolId)", "address[] tokens,uint256[] balances,uint256 lastChangeBlock", "view"),
    fn("getPool(bytes32 poolId)", "address pool,uint8 specialty", "view"),
])

write("ChainlinkAggregatorV3", [
    fn("decimals()", "uint8", "view"),
    fn("description()", "string", "view"),
    fn("version()", "uint256", "view"),
    fn("latestRoundData()", "uint80 roundId,int256 answer,uint256 startedAt,uint256 updatedAt,uint80 answeredInRound", "view"),
    fn("getRoundData(uint80 roundId)", "uint80 id,int256 answer,uint256 startedAt,uint256 updatedAt,uint80 answeredInRound", "view"),
])

write("CompoundComptroller", [
    fn("markets(address cToken)", "bool isListed,uint256 collateralFactorMantissa,bool isComped", "view"),
    fn("enterMarkets(address[] cTokens)", "uint256[] returnCodes"),
    fn("exitMarket(address cTokenAddress)", "uint256 returnCode"),
    fn("getAllMarkets()", "address[]", "view"),
    fn("oracle()", "address", "view"),
    fn("getAccountLiquidity(address account)", "uint256 error,uint256 liquidity,uint256 shortfall", "view"),
    fn("liquidateBorrowAllowed(address cTokenBorrowed,address cTokenCollateral,address liquidator,address borrower,uint256 repayAmount)", "uint256", "view"),
    event("MarketListed(address indexed cToken)"),
])

write("cToken", [
    fn("exchangeRateStored()", "uint256", "view"),
    fn("exchangeRateCurrent()", "uint256"),
    fn("balanceOf(address owner)", "uint256", "view"),
    fn("underlying()", "address", "view"),
    fn("comptroller()", "address", "view"),
    fn("getCash()", "uint256", "view"),
    fn("totalBorrows()", "uint256", "view"),
    fn("totalReserves()", "uint256", "view"),
    fn("totalSupply()", "uint256", "view"),
    fn("accrueInterest()", "uint256"),
    fn("mint(uint256 mintAmount)", "uint256"),
    fn("redeem(uint256 redeemTokens)", "uint256"),
    fn("redeemUnderlying(uint256 redeemAmount)", "uint256"),
    fn("borrow(uint256 borrowAmount)", "uint256"),
    fn("repayBorrow(uint256 repayAmount)", "uint256"),
    fn("liquidateBorrow(address borrower,uint256 repayAmount,address cTokenCollateral)", "uint256"),
])

write("CurvePool", [
    fn("get_virtual_price()", "uint256", "view"),
    fn("get_p()", "uint256", "view"),
    fn("A()", "uint256", "view"),
    fn("fee()", "uint256", "view"),
    fn("coins(uint256 i)", "address", "view"),
    fn("balances(uint256 i)", "uint256", "view"),
    fn("get_dy(int128 i,int128 j,uint256 dx)", "uint256", "view"),
    fn("get_dy(uint256 i,uint256 j,uint256 dx)", "uint256", "view"),
    fn("exchange(int128 i,int128 j,uint256 dx,uint256 min_dy)", "uint256"),
    fn("exchange(uint256 i,uint256 j,uint256 dx,uint256 min_dy)", "uint256"),
])

write("Multicall3", [
    {"type": "function", "name": "aggregate3", "stateMutability": "payable",
     "inputs": [tuparr("calls", ["address target", "bool allowFailure", "bytes callData"])],
     "outputs": [{"name": "returnData", "type": "tuple[]", "components": [parse_param("bool success"), parse_param("bytes returnData")]}]},
    {"type": "function", "name": "aggregate", "stateMutability": "payable",
     "inputs": [tuparr("calls", ["address target", "bytes callData"])],
     "outputs": [{"name": "blockNumber", "type": "uint256"}, {"name": "returnData", "type": "bytes[]"}]},
    fn("getEthBalance(address addr)", "uint256 balance", "view"),
    fn("getBlockNumber()", "uint256 blockNumber", "view"),
    fn("getBlockHash(uint256 blockNumber)", "bytes32 blockHash", "view"),
])

order_parameters = {
    "name": "parameters", "type": "tuple", "components": [
        parse_param("address offerer"), parse_param("address zone"),
        tuparr("offer", ["uint8 itemType", "address token", "uint256 identifier", "uint256 amount"]),
        tuparr("consideration", ["uint8 itemType", "address token", "uint256 identifier", "uint256 amount", "address recipient"]),
        parse_param("uint256 orderType"), parse_param("uint256 startTime"), parse_param("uint256 endTime"),
        parse_param("bytes32 zoneHash"), parse_param("uint256 salt"), parse_param("bytes32 conduitKey"),
        parse_param("uint256 totalOriginalConsiderationItems"),
    ]
}
advanced_order = {
    "name": "advancedOrder", "type": "tuple", "components": [
        order_parameters, parse_param("uint120 numerator"), parse_param("uint120 denominator"),
        parse_param("bytes signature"), parse_param("bytes extraData"),
    ]
}
write("Seaport", [
    {"type": "function", "name": "fulfillAdvancedOrder", "stateMutability": "payable",
     "inputs": [advanced_order, parse_param("bytes32[] criteriaResolvers"),
                parse_param("bytes32 fulfillerConduitKey"), parse_param("address recipient")],
     "outputs": [parse_param("bool fulfilled")]},
    fn("getContractOffererNonce(address contractOfferer)", "uint256", "view"),
    fn("information()", "string version,bytes32 domainSeparator,address conduitController", "view"),
])

write("EIP1271", [fn("isValidSignature(bytes32 hash,bytes signature)", "bytes4 magicValue", "view")])
write("EIP3009", [
    fn("transferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce,uint8 v,bytes32 r,bytes32 s)"),
    fn("transferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce,bytes signature)"),
    fn("authorizationState(address authorizer,bytes32 nonce)", "bool", "view"),
])

write("AttackFactory", [
    fn("deploy(bytes32 salt,bytes creationCode)", "address instance"),
    fn("computeAddress(bytes32 salt,bytes32 initCodeHash)", "address", "view"),
    event("Deployed(address indexed instance,bytes32 salt)"),
])
write("AttackBase", [
    fn("run(bytes data)", "uint256 profit"),
    fn("owner()", "address", "view"),
    fn("sweep(address token,address to)"),
    event("Profit(address indexed token,uint256 amount)"),
])

for path in sorted(OUT.glob("*.json")):
    parsed = json.loads(path.read_text())
    if not isinstance(parsed, list) or not parsed:
        raise SystemExit(f"{path}: invalid ABI")
print(f"wrote {len(list(OUT.glob('*.json')))} ABI files")
