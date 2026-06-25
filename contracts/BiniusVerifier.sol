// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IBiniusVerifier} from "./IBiniusVerifier.sol";
import {Proof, VerificationKey} from "./Types.sol";
import {Transcript} from "./libraries/Transcript.sol";
import {IntMul} from "./phases/IntMul.sol";
import {BitAnd} from "./phases/BitAnd.sol";
import {Shift} from "./phases/Shift.sol";
import {RingSwitch} from "./phases/RingSwitch.sol";
import {FRI} from "./phases/FRI.sol";

/// @title BiniusVerifier — on-chain Binius64 (BaseFold IOP) proof verifier
/// @notice Mirrors `IOPVerifier::verify`
///         (`binius-zk/binius64 crates/verifier/src/verify.rs`) phase-for-phase:
///         bind public inputs → read trace root → IntMul → BitAnd → Shift →
///         RingSwitch → FRI/PCS opening.
///
/// @dev    STATUS — CONSUMPTION-COMPLETE, SOUNDNESS IN PROGRESS. `verify` walks
///         the entire real proof with byte-exact Fiat–Shamir (every challenge
///         matches the upstream verifier; the cursor lands exactly at proof end).
///         The per-phase `assert_zero` algebra + FRI Merkle verification are being
///         layered in (see PORT_PROGRESS.md Phase 2). Until those land, `verify`
///         confirms the proof is STRUCTURALLY well-formed and Fiat–Shamir-correct,
///         but does NOT yet reject all invalid proofs. DO NOT rely on it for
///         soundness yet. Specialized to the keccak pre-image circuit
///         (n_mul=0, log_inv_rate=1) via the phase consumers.
contract BiniusVerifier is IBiniusVerifier {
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
        require(publicInputs.length == (uint256(1) << vk.logPublicWords), "bad public length");
        bytes calldata p = proof.transcript;

        // Phase 0–1: bind public inputs, read the trace Merkle root.
        Transcript.State memory t = Transcript.init();
        Transcript.observe(t, _encodePublic(publicInputs));
        Transcript.readDigest(t, p);

        // Phases 2–8: walk the protocol, driving Fiat–Shamir from the proof tape.
        IntMul.consume(t, p);
        BitAnd.consume(t, p, vk.logNAnd);
        Shift.consume(t, p, vk.logWordCount);
        RingSwitch.consume(t, p);
        FRI.consume(t, p);

        // The whole proof must be consumed with nothing left over.
        require(t.pos == p.length, "proof not fully consumed");

        return true;
    }

    /// `encode_public`: pack pairs of 64-bit words into B128 elements
    /// (`w1 << 64 | w0`); the 16-LE serialization equals each u64's 8 LE bytes
    /// concatenated, which is what is absorbed.
    function _encodePublic(uint64[] calldata publicInputs) internal pure returns (bytes memory out) {
        out = new bytes(publicInputs.length * 8);
        for (uint256 i = 0; i < publicInputs.length; i++) {
            uint64 w = publicInputs[i];
            for (uint256 b = 0; b < 8; b++) {
                out[i * 8 + b] = bytes1(uint8(w >> (8 * b)));
            }
        }
    }
}
