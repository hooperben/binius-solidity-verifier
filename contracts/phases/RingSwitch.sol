// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Transcript} from "../libraries/Transcript.sol";

/// @title RingSwitch — Binius64 ring-switch + public-input batching consumption
/// @notice §1D + phase 9. log_packing = LOG_DEGREE(B128/B1) = 7. Sequence:
///           - recv_many(1<<7 = 128) (s_hat_v); assert (deferred); transpose (local)
///           - sample_many(7) (r_double_prime)
///           - sample batch_coeff (public-input batching)
///         ⇒ 8 samples, 128 reads. Outputs (eq_r_double_prime, sumcheck_claim,
///         batched_claim, transparent closure) feed the FRI/PCS opening (G).
/// @dev Consumption only; the assert + claim algebra is layered later.
library RingSwitch {
    uint256 internal constant LOG_PACKING = 7; // 128 = 2^7

    function consume(Transcript.State memory t, bytes calldata proof)
        internal
        pure
        returns (uint256[] memory chals)
    {
        chals = new uint256[](LOG_PACKING + 1);
        uint256 ci = 0;

        _skip(t, proof, 1 << LOG_PACKING); // s_hat_v (128)
        for (uint256 i = 0; i < LOG_PACKING; i++) {
            chals[ci++] = Transcript.sampleScalar(t); // r_double_prime
        }
        chals[ci++] = Transcript.sampleScalar(t); // batch_coeff
    }

    function _skip(Transcript.State memory t, bytes calldata proof, uint256 n) private pure {
        for (uint256 i = 0; i < n; i++) {
            Transcript.readScalar(t, proof);
        }
    }
}
