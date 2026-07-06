// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Transcript} from "../libraries/Transcript.sol";

/// @title IntMul — Binius64 IntMul-reduction transcript consumption (n_vars=0)
/// @notice For the keccak circuit the IntMul constraint count pads to 1, so
///         `log_n_constraints = 0` (n_vars=0) and the read/sample COUNTS are
///         fully static (see docs/INTMUL_NVARS0_SPEC.md). This implements the
///         exact ordered transcript consumption — 616 B128 reads, 34 challenge
///         samples — which drives Fiat–Shamir for every downstream phase.
///
/// @dev    Consumption only: the 14 `assert_zero` soundness checks (local field
///         algebra over the read values) are layered on later. Consumption does
///         not depend on read values, only on the static structure, so getting
///         it right keeps the whole transcript in sync. `log_bits=6` ⇒ 2^6=64.
///         PROTOCOL UPDATE (upstream, mid-2026): phase 3 now samples r_I^b
///         (sample_many(log_bits) = 6) to recombine the 2^k per-bit exponent
///         claims into one — +6 samples vs the original port, reads unchanged
///         (proof stays 387280 bytes).
library IntMul {
    /// Consume the IntMul reduction; returns the 34 sampled challenges in order.
    function consume(Transcript.State memory t, bytes calldata proof)
        internal
        pure
        returns (uint256[] memory chals)
    {
        chals = new uint256[](34);
        uint256 ci = 0;

        // S0b: exp_eval (S0a sample_many(0) draws nothing).
        _skip(t, proof, 1);

        // Phase 1 — prodcheck, 6 levels. Level L has (L-1) mlecheck rounds
        // (each: recv_many(2) + sample), then recv_array<2> + sample r.
        for (uint256 L = 1; L <= 6; L++) {
            for (uint256 j = 0; j + 1 < L; j++) {
                _skip(t, proof, 2);
                chals[ci++] = Transcript.sampleScalar(t);
            }
            _skip(t, proof, 2);
            chals[ci++] = Transcript.sampleScalar(t);
        }
        _skip(t, proof, 64); // b_leaves_evals

        // Phase 2: local only (no transcript I/O).

        // Phase 3: batch_coeff sample; b_evals(64); gpow_a(1); c_lo,c_hi(2);
        // then r_I^b = sample_many(log_bits=6) — recombines the 64 per-bit
        // exponent claims into one for phases 4/5.
        chals[ci++] = Transcript.sampleScalar(t);
        _skip(t, proof, 64 + 1 + 2);
        for (uint256 i = 0; i < 6; i++) {
            chals[ci++] = Transcript.sampleScalar(t);
        }

        // Phase 4: 5 layers (depth 0..4): batch_coeff sample; recv_many(2*3*2^depth).
        for (uint256 depth = 0; depth < 5; depth++) {
            chals[ci++] = Transcript.sampleScalar(t);
            _skip(t, proof, 2 * (3 << depth));
        }

        // Phase 5: batch_coeff sample; 4× recv_many(64).
        chals[ci++] = Transcript.sampleScalar(t);
        _skip(t, proof, 4 * 64);
    }

    function _skip(Transcript.State memory t, bytes calldata proof, uint256 n) private pure {
        for (uint256 i = 0; i < n; i++) {
            Transcript.readScalar(t, proof);
        }
    }
}
