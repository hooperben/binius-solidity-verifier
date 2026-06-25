// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Transcript} from "../libraries/Transcript.sol";

/// @title FRI — Binius64 BaseFold/FRI opening transcript consumption (§1E)
/// @notice Keccak-specialized params (log_witness_elems=10, log_inv_rate=1):
///         log_msg_len=10, log_batch_size=4, fold_arities=[] (no intermediate FRI
///         oracles), n_test_queries=232, one commit-round digest at basefold
///         round 4, coset=2^4=16 B128, shared Merkle layer=2^7=128 digests,
///         terminal codeword=2^(6+1)=128 B128. Sequence:
///           basefold loop r=0..9: read_vec(2) (observed) + [if r==4: read digest
///             (observed)] + sample fold challenge.  (final round 10 reads nothing)
///           query phase: sample_bits omitted (no proof bytes; nothing samples
///             after); decommitment (NOT observed): 128 layer digests, then
///             232×(16 B128 coset), then 128 B128 terminal codeword.
///         ⇒ 10 samples; consumes basefold 352 B + query 65536 B = 65888 B,
///         landing the cursor exactly at proof end (validated).
/// @dev Consumption only; the FRI folding/Merkle soundness checks are layered later.
library FRI {
    uint256 internal constant N_VARS = 10; // log_msg_len
    uint256 internal constant COMMIT_ROUND = 4; // single commit round (log_batch_size)
    uint256 internal constant N_TEST_QUERIES = 232;
    uint256 internal constant COSET = 16; // 1 << log_batch_size
    uint256 internal constant LAYER_DIGESTS = 128; // 1 << layer_depth (7)
    uint256 internal constant TERMINAL_LEN = 128; // 1 << (n_final_challenges + log_inv_rate)

    function consume(Transcript.State memory t, bytes calldata proof)
        internal
        pure
        returns (uint256[] memory chals)
    {
        chals = new uint256[](N_VARS);

        // BaseFold sumcheck loop (reads observed → drive the fold challenges).
        for (uint256 r = 0; r < N_VARS; r++) {
            _skip(t, proof, 2); // round poly read_vec(2)
            if (r == COMMIT_ROUND) {
                Transcript.readDigest(t, proof); // FRI commitment (observed)
            }
            chals[r] = Transcript.sampleScalar(t); // fold challenge
        }
        // Final process_round (round N_VARS) is not a commit round: no read.

        // FRI query phase. sample_bits(index_bits)×232 draw from the challenger
        // (no proof bytes) and nothing samples afterwards, so omitted for
        // consumption. All following reads are decommitment (NOT observed); their
        // values are not needed during consumption, so fast-skip the byte span:
        //   layer: 128 digests×32 ; cosets: 232×16 B128×16 ; terminal: 128 B128×16.
        Transcript.skipBytes(t, LAYER_DIGESTS * 32);
        Transcript.skipBytes(t, N_TEST_QUERIES * COSET * 16);
        Transcript.skipBytes(t, TERMINAL_LEN * 16);
    }

    function _skip(Transcript.State memory t, bytes calldata proof, uint256 n) private pure {
        for (uint256 i = 0; i < n; i++) {
            Transcript.readScalar(t, proof);
        }
    }
}
