// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GF128} from "./GF128.sol";

/// @title Sumcheck — Binius64 sumcheck / mlecheck round reduction
/// @notice Per-round verifier reduction for the two sumcheck flavours used by the
///         IOP verifier (`crates/ip/src/sumcheck/verify.rs`, `mlecheck.rs`):
///
///         * `reduce` (plain sumcheck): the round proof omits the TOP coefficient
///           `a_d`, recovered from the claimed sum via `s = R(0)+R(1)`:
///             `a_d = sum - a_0 - Σ recv` ; new sum = R(challenge).
///         * `reduceMle` (MLE-check): the round proof omits the BOTTOM coefficient
///           `a_0`, recovered via `s = (1-α)R(0)+αR(1)`:
///             `a_0 = eval - α·Σ recv` ; new eval = R(challenge).
///
///         `recv` holds the `degree` transmitted coefficients (low→high for
///         sumcheck = a_0..a_{d-1}; high coeffs a_1..a_d for mlecheck). In
///         GF(2^128), subtraction is XOR. Evaluation is Horner in the monomial
///         basis (`evaluate_univariate`).
library Sumcheck {
    /// One plain-sumcheck round: recover a_d from `sum`, return R(challenge).
    function reduce(uint256 sum, uint256[] memory recv, uint256 challenge)
        internal
        pure
        returns (uint256)
    {
        uint256 n = recv.length; // = degree
        uint256 xorAll = 0;
        for (uint256 i = 0; i < n; i++) {
            xorAll ^= recv[i];
        }
        // a_d = sum - a_0 - Σ recv  (XOR in GF(2^128)); a_0 = recv[0]
        uint256 aD = sum ^ recv[0] ^ xorAll;
        // Horner over full coeffs [recv[0..n-1], aD], highest first.
        uint256 acc = aD;
        for (uint256 i = n; i > 0; i--) {
            acc = GF128.mul(acc, challenge) ^ recv[i - 1];
        }
        return acc;
    }

    /// One MLE-check round: recover a_0 from `eval` and `alpha`, return R(challenge).
    function reduceMle(uint256 eval, uint256 alpha, uint256[] memory recv, uint256 challenge)
        internal
        pure
        returns (uint256)
    {
        uint256 n = recv.length; // = degree; recv = a_1..a_d
        uint256 xorAll = 0;
        for (uint256 i = 0; i < n; i++) {
            xorAll ^= recv[i];
        }
        // a_0 = eval - α·Σ recv
        uint256 a0 = eval ^ GF128.mul(alpha, xorAll);
        // Horner over full coeffs [a0, recv[0..n-1]], highest first.
        uint256 acc = recv[n - 1];
        for (uint256 i = n - 1; i > 0; i--) {
            acc = GF128.mul(acc, challenge) ^ recv[i - 1];
        }
        acc = GF128.mul(acc, challenge) ^ a0;
        return acc;
    }
}
