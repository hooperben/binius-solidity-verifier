// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Minimal sample contract to prove out the testing environment.
///         Replace with the binius verifier work.
contract Counter {
    uint256 public count;

    event Incremented(uint256 newCount);

    function increment() external {
        count += 1;
        emit Incremented(count);
    }

    function incrementBy(uint256 by) external {
        require(by > 0, "by must be > 0");
        count += by;
        emit Incremented(count);
    }
}
