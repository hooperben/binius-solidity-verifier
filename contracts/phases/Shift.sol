// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Transcript} from "../libraries/Transcript.sol";

/// @title Shift — Binius64 Shift-reduction transcript consumption (§1C)
/// @notice Ties the BitAnd/IntMul claims to the committed trace. Sequence:
///           - sample bitand_lambda, intmul_lambda (2)
///           - sumcheck(degree=2, 2·LOG_WORD_SIZE_BITS = 12 rounds)
///           - sumcheck(degree=2, log_word_count rounds), where
///             log_word_count = max(log2_ceil(committed_total_len), LOG_WORDS_PER_ELEM=1)
///           - recv_one(witness_eval)
///         ⇒ (2 + 12 + log_word_count) samples, (2·12 + 2·log_word_count + 1) reads.
/// @dev Consumption only; check_eval soundness (local) is layered later.
library Shift {
    uint256 internal constant FIRST_SUMCHECK_ROUNDS = 12; // 2 * LOG_WORD_SIZE_BITS

    function consume(Transcript.State memory t, bytes calldata proof, uint256 logWordCount)
        internal
        pure
        returns (uint256[] memory chals)
    {
        chals = new uint256[](2 + FIRST_SUMCHECK_ROUNDS + logWordCount);
        uint256 ci = 0;

        chals[ci++] = Transcript.sampleScalar(t); // bitand_lambda
        chals[ci++] = Transcript.sampleScalar(t); // intmul_lambda

        for (uint256 r = 0; r < FIRST_SUMCHECK_ROUNDS; r++) {
            _skip(t, proof, 2);
            chals[ci++] = Transcript.sampleScalar(t);
        }
        for (uint256 r = 0; r < logWordCount; r++) {
            _skip(t, proof, 2);
            chals[ci++] = Transcript.sampleScalar(t);
        }
        _skip(t, proof, 1); // witness_eval
    }

    function _skip(Transcript.State memory t, bytes calldata proof, uint256 n) private pure {
        for (uint256 i = 0; i < n; i++) {
            Transcript.readScalar(t, proof);
        }
    }
}
