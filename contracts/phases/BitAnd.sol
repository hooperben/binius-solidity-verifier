// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Transcript} from "../libraries/Transcript.sol";

/// @title BitAnd — Binius64 BitAnd-reduction transcript consumption
/// @notice Zerocheck over the AND constraints (§1B). For keccak n_and pads to
///         2048 ⇒ log_n_and = 11. Sequence:
///           - small-field zerocheck challenges [0x2,0x4,0x10] (first min(3,log)) — NO draw
///           - sample (log_n_and - n_small) big-field zerocheck challenges
///           - recv_many(64) univariate coeffs; sample z (univariate sumcheck challenge)
///           - sumcheck(degree=2, log_n_and rounds): each recv_many(2) + sample
///           - recv_array<3> (a,b,c evals); assert (deferred)
///         ⇒ (log_n_and - n_small + 1 + log_n_and) samples, (64 + 2·log_n_and + 3) reads.
/// @dev Consumption only; the final assert a*b - c - eval == 0 is layered later.
library BitAnd {
    function consume(Transcript.State memory t, bytes calldata proof, uint256 logNAnd)
        internal
        pure
        returns (uint256[] memory chals)
    {
        uint256 nSmall = logNAnd < 3 ? logNAnd : 3;
        uint256 nBig = logNAnd - nSmall;
        chals = new uint256[](nBig + 1 + logNAnd);
        uint256 ci = 0;

        // big-field zerocheck challenges
        for (uint256 i = 0; i < nBig; i++) {
            chals[ci++] = Transcript.sampleScalar(t);
        }
        _skip(t, proof, 64); // univariate_message_coeffs_ext_domain
        chals[ci++] = Transcript.sampleScalar(t); // univariate sumcheck challenge z

        // sumcheck, degree 2, log_n_and rounds
        for (uint256 r = 0; r < logNAnd; r++) {
            _skip(t, proof, 2);
            chals[ci++] = Transcript.sampleScalar(t);
        }
        _skip(t, proof, 3); // a_eval, b_eval, c_eval
    }

    function _skip(Transcript.State memory t, bytes calldata proof, uint256 n) private pure {
        for (uint256 i = 0; i < n; i++) {
            Transcript.readScalar(t, proof);
        }
    }
}
