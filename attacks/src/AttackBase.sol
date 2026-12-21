// SPDX-License-Identifier: MIT
pragma solidity >=0.8.19;

interface IERC20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @notice Shared base for every ULTRON attack template.
/// @dev Custom errors only (ST-9). No literal addresses. Owner-triggered only.
abstract contract AttackBase {
    error NotOwner();
    error ZeroAddress();
    error ProfitTooLow(uint256 realized, uint256 minimum);
    error CallFailed(address target);
    error SweepFailed();
    error FlashNotAuthorized(address caller);

    address payable public immutable owner;
    address payable public immutable destination;

    constructor(address payable owner_, address payable destination_) {
        if (owner_ == address(0) || destination_ == address(0)) revert ZeroAddress();
        owner = owner_;
        destination = destination_;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    receive() external payable virtual {}

    // ------------------------------------------------------------------
    // low-level helpers: hostile-token safe (never trust return values blindly,
    // always measure the real balance)
    // ------------------------------------------------------------------
    function _call(address target, bytes memory data) internal returns (bytes memory out) {
        bool ok;
        (ok, out) = target.call(data);
        if (!ok) _bubble(out);
    }

    function _callValue(address target, bytes memory data, uint256 value) internal returns (bytes memory out) {
        bool ok;
        (ok, out) = target.call{value: value}(data);
        if (!ok) _bubble(out);
    }

    function _bubble(bytes memory out) private pure {
        if (out.length > 0) {
            assembly {
                revert(add(out, 32), mload(out))
            }
        }
        revert SweepFailed();
    }

    function _balance(address token) internal view returns (uint256) {
        if (token == address(0)) return address(this).balance;
        (bool ok, bytes memory data) = token.staticcall(
            abi.encodeWithSelector(IERC20Minimal.balanceOf.selector, address(this))
        );
        if (!ok || data.length < 32) return 0;
        return abi.decode(data, (uint256));
    }

    function _balanceOf(address token, address who) internal view returns (uint256) {
        if (token == address(0)) return who.balance;
        (bool ok, bytes memory data) = token.staticcall(
            abi.encodeWithSelector(IERC20Minimal.balanceOf.selector, who)
        );
        if (!ok || data.length < 32) return 0;
        return abi.decode(data, (uint256));
    }

    /// @notice Sweep the measured balance (never a calldata amount) to destination.
    function _sweep(address token) internal {
        if (token == address(0)) {
            uint256 bal = address(this).balance;
            if (bal > 0) {
                (bool ok, ) = destination.call{value: bal}("");
                if (!ok) revert SweepFailed();
            }
            return;
        }
        uint256 bal = _balance(token);
        if (bal == 0) return;
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSelector(IERC20Minimal.transfer.selector, destination, bal)
        );
        if (!ok || (data.length >= 32 && !abi.decode(data, (bool)))) revert SweepFailed();
    }

    function _approve(address token, address spender, uint256 amount) internal {
        _call(token, abi.encodeWithSelector(IERC20Minimal.approve.selector, spender, amount));
    }

    function _enforceProfit(uint256 realized, uint256 minimum) internal pure {
        if (realized < minimum) revert ProfitTooLow(realized, minimum);
    }

    /// @notice ST-5: single-use contract destroys itself after the sweep.
    function _destroy() internal {
        selfdestruct(destination);
    }

    // ------------------------------------------------------------------
    // flash-loan dispatch: set the active lender then call it; the callback
    // routes to _onFlashLoan with the borrowed tokens.
    // ------------------------------------------------------------------
    uint8 internal _loanKind; // 1 = balancer, 2 = aave simple, 3 = univ3
    address internal _lender;

    function _loanKindSet(uint8 kind, address lender) internal {
        _loanKind = kind;
        _lender = lender;
    }

    function receiveFlashLoan(
        address[] memory tokens,
        uint256[] memory amounts,
        uint256[] memory feeAmounts,
        bytes memory userData
    ) external {
        if (msg.sender != _lender || _loanKind != 1) revert FlashNotAuthorized(msg.sender);
        _loanKind = 0;
        _onFlashLoan(1, tokens, amounts, feeAmounts, userData);
    }

    function executeOperation(
        address asset,
        uint256 amount,
        uint256 premium,
        address initiator,
        bytes memory params
    ) external returns (bool) {
        if (msg.sender != _lender || _loanKind != 2 || initiator != address(this)) {
            revert FlashNotAuthorized(msg.sender);
        }
        _loanKind = 0;
        address[] memory tokens = new address[](1);
        uint256[] memory amounts = new uint256[](1);
        uint256[] memory fees = new uint256[](1);
        tokens[0] = asset;
        amounts[0] = amount;
        fees[0] = premium;
        _onFlashLoan(2, tokens, amounts, fees, params);
        return true;
    }

    address[2] internal _v3Tokens;
    uint256[2] internal _v3Amounts;

    function uniswapV3FlashCallback(uint256 fee0, uint256 fee1, bytes calldata data) external {
        if (msg.sender != _lender || _loanKind != 3) revert FlashNotAuthorized(msg.sender);
        _loanKind = 0;
        uint256[2] memory fees = [fee0, fee1];
        _onFlashLoanV3(_v3Tokens, _v3Amounts, fees, data);
    }

    /// Child templates override to run the exploit inside the loan.
    function _onFlashLoan(
        uint8 kind,
        address[] memory tokens,
        uint256[] memory amounts,
        uint256[] memory fees,
        bytes memory userData
    ) internal virtual {}

    function _onFlashLoanV3(
        address[2] memory tokens,
        uint256[2] memory amounts,
        uint256[2] memory fees,
        bytes calldata data
    ) internal virtual {}
}
