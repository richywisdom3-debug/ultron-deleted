// SPDX-License-Identifier: MIT
pragma solidity >=0.8.19;

/// @notice Single-use CREATE2 deployment factory. One factory per op (ST-4).
/// @dev On post-Cancun chains SELFDESTRUCT clears code only when the contract
/// was created in the same transaction, so ``deployAndCall`` deploys and runs
/// the attack in one tx — leaving no code behind (ST-5).
contract AttackFactory {
    event Deployed(address indexed instance, bytes32 salt);

    error DeployFailed();
    error CallFailed();

    function deploy(bytes32 salt, bytes memory creationCode) external returns (address instance) {
        assembly {
            instance := create2(0, add(creationCode, 0x20), mload(creationCode), salt)
        }
        if (instance == address(0)) revert DeployFailed();
        emit Deployed(instance, salt);
    }

    /// @notice Deploy via CREATE2 then immediately run the instance in the same tx.
    function deployAndCall(bytes32 salt, bytes memory creationCode, bytes calldata callData)
        external
        returns (address instance, bytes memory result)
    {
        assembly {
            instance := create2(0, add(creationCode, 0x20), mload(creationCode), salt)
        }
        if (instance == address(0)) revert DeployFailed();
        emit Deployed(instance, salt);
        bool ok;
        (ok, result) = instance.call(callData);
        if (!ok) revert CallFailed();
    }

    function computeAddress(bytes32 salt, bytes32 initCodeHash) external view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }
}
