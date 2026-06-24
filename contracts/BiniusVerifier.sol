// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IBiniusVerifier} from "./IBiniusVerifier.sol";
import {Proof, VerificationKey} from "./Types.sol";
import {Transcript} from "./libraries/Transcript.sol";
import {GF128} from "./libraries/GF128.sol";

/// @title BiniusVerifier — on-chain Binius64 (BaseFold IOP) proof verifier
/// @notice Skeleton mirroring `IOPVerifier::verify`
///         (`third_party/binius64/crates/verifier/src/verify.rs`) phase-for-phase.
///         Each phase is a documented stub; see VERIFIER_PLAN.md for the full
///         mapping, the proof wire format, and the implementation roadmap.
///
/// @dev    THIS IS A SCAFFOLD, NOT A WORKING VERIFIER. `verify` reverts in the
///         first unimplemented phase. The structure exists so the phases can be
///         filled in and tested one at a time against Rust-generated vectors.
contract BiniusVerifier is IBiniusVerifier {
    using Transcript for Transcript.State;

    VerificationKey internal vk;

    constructor(VerificationKey memory _vk) {
        vk = _vk;
    }

    /// @inheritdoc IBiniusVerifier
    function verify(uint64[] calldata publicInputs, Proof calldata proof)
        external
        view
        override
        returns (bool)
    {
        // Phase 0: bind public inputs into the Fiat–Shamir transcript.
        require(publicInputs.length == (uint256(1) << vk.logPublicWords), "bad public length");
        Transcript.State memory t = Transcript.init();
        t.observe(_encodePublic(publicInputs));

        // Phase 1: read + observe the trace Merkle root (commitment).
        // bytes32 traceRoot = _readRoot(proof); t.observe32(traceRoot);

        // Phase 2: IntMul reduction (sumcheck). -> evals (a, b, c_lo, c_hi)
        _verifyIntMulReduction(t, proof);

        // Phase 3: BitAnd reduction (zerocheck). -> evals (a, b, c), z_challenge
        _verifyBitAndReduction(t, proof);

        // Phase 4: assemble IntMul final claim via Lagrange coeffs at r_zhat_prime.
        // Phase 5: shift / linear-operator reduction.
        _verifyShiftReduction(t, proof);

        // Phase 6: public-input consistency check (shift::check_eval).
        // Phase 7: ring-switching (GF(2^128) claim -> GF(2) packed claim).
        _verifyRingSwitch(t, proof);

        // Phase 8: batch public-input check + BaseFold/FRI opening + Merkle paths.
        _verifyPcsOpening(t, proof);

        return true;
    }

    // ------------------------------------------------------------------
    // Phase stubs — each maps to a function/section in verify.rs.
    // ------------------------------------------------------------------

    /// Maps to `verify_intmul_reduction`. Sumcheck over `log2(nMulConstraints)`
    /// rounds, producing evaluation claims for the multiplication operands.
    function _verifyIntMulReduction(Transcript.State memory, Proof calldata) internal view {
        revert("phase 2 (intmul) not implemented");
    }

    /// Maps to `verify_bitand_reduction`. Zerocheck mixing the fixed small-field
    /// challenges [0x2, 0x4, 0x10] with sampled big-field challenges.
    function _verifyBitAndReduction(Transcript.State memory, Proof calldata) internal view {
        revert("phase 3 (bitand) not implemented");
    }

    /// Maps to `shift::verify` + `shift::check_eval`. Ties the BitAnd/IntMul
    /// claims to the committed trace via the shift/linear operators.
    function _verifyShiftReduction(Transcript.State memory, Proof calldata) internal view {
        revert("phase 5 (shift) not implemented");
    }

    /// Maps to `ring_switch::verify`. Reduces the B128 evaluation claim to a
    /// GF(2)-packed multilinear sumcheck claim.
    function _verifyRingSwitch(Transcript.State memory, Proof calldata) internal view {
        revert("phase 7 (ring-switch) not implemented");
    }

    /// Maps to `channel.verify_oracle_relations` (BaseFold/FRI). The gas-dominant
    /// loop: for each of `nTestQueries` queries, verify a Merkle path of length
    /// `logCodeLen` into the trace commitment and check the FRI folding relations,
    /// then the final transparent-evaluation check.
    function _verifyPcsOpening(Transcript.State memory, Proof calldata) internal view {
        revert("phase 8 (FRI/PCS) not implemented");
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /// Maps to `encode_public`: pack pairs of 64-bit words into B128 elements
    /// (`w1 << 64 | w0`) and serialize for absorption.
    function _encodePublic(uint64[] calldata publicInputs) internal pure returns (bytes memory out) {
        // publicInputs.length is a power of two and even (ValueVecLayout invariant).
        out = new bytes(publicInputs.length * 8);
        for (uint256 i = 0; i < publicInputs.length; i++) {
            uint64 w = publicInputs[i];
            // little-endian word, matching the transcript's byte serialization.
            for (uint256 b = 0; b < 8; b++) {
                out[i * 8 + b] = bytes1(uint8(w >> (8 * b)));
            }
        }
    }
}
