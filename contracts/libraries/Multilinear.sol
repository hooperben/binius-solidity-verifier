// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GF128} from "./GF128.sol";

/// @title Multilinear — multilinear-extension evaluation over GF(2^128)
/// @notice Port of binius_math `evaluate_inplace_scalars`
///         (`crates/math/src/multilinear/evaluate.rs`): evaluate the multilinear
///         extension of `evals` (length 2^k) at the k-coordinate `point`. Folds
///         high coordinate first; in GF(2^128) subtraction/addition are XOR.
///         Soundness primitive reused by the RingSwitch, IntMul phase-1, and FRI
///         transparent checks.
library Multilinear {
    /// @dev Mutates `evals` in place; returns the evaluation. `evals.length` must
    ///      equal `1 << point.length`.
    function eval(uint256[] memory evals, uint256[] memory point)
        internal
        pure
        returns (uint256)
    {
        uint256 k = point.length;
        require(evals.length == (uint256(1) << k), "Multilinear: bad length");
        for (uint256 c = k; c > 0; c--) {
            uint256 logHalf = c - 1;
            uint256 half = uint256(1) << logHalf;
            uint256 pi = point[logHalf];
            for (uint256 j = 0; j < half; j++) {
                uint256 delta = evals[j + half] ^ evals[j];
                evals[j] = evals[j] ^ GF128.mul(pi, delta);
            }
        }
        return evals[0];
    }
}
