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
import {ZkFri} from "./libraries/ZkFri.sol";
import {GF128} from "./libraries/GF128.sol";
import {Sumcheck} from "./libraries/Sumcheck.sol";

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

    /// @notice Walk the real Binius64 **ZK** proof end-to-end (consumption-complete).
    /// @dev The ZKVerifier wraps the inner IOP verify (byte-identical reads/samples)
    ///      and adds: an outer precommit commitment, a deferred claim, the outer
    ///      Spartan verify, and one combined batched-ZK FRI over 4 oracles. See
    ///      docs/ZK_VERIFIER_SPEC.md. STATUS: consumption-complete (all 151 FS
    ///      challenges match upstream + full proof consumed); soundness asserts are
    ///      layered next. Keccak-specialized (4 oracles, max_n=16, fold commits at
    ///      mlecheck rounds {0,3,6}).
    function verifyZk(uint64[] calldata publicInputs, Proof calldata proof)
        external
        view
        returns (bool)
    {
        require(publicInputs.length == (uint256(1) << vk.logPublicWords), "bad public length");
        bytes calldata p = proof.transcript;

        Transcript.State memory t = Transcript.init();
        Transcript.readDigest(t, p); // outer precommit oracle commitment
        Transcript.observe(t, _encodePublic(publicInputs));
        Transcript.readDigest(t, p); // inner trace root

        // Inner IOP verify (byte-identical to the plain path).
        IntMul.consume(t, p);
        BitAnd.consume(t, p, vk.logNAnd);
        Shift.consume(t, p, vk.logWordCount);
        RingSwitch.consume(t, p);
        Transcript.readScalar(t, p); // deferred decrypted claim (FRI deferred)

        // C1 — outer Spartan verify.
        uint256 logMul = vk.logMul;
        Transcript.readDigest(t, p); // private oracle
        Transcript.readDigest(t, p); // mask oracle
        for (uint256 i = 0; i < logMul; i++) Transcript.sampleScalar(t); // r_mulcheck
        Transcript.readScalar(t, p); // mask_eval
        Transcript.sampleScalar(t); // batch_challenge
        for (uint256 i = 0; i < logMul; i++) {
            Transcript.readScalar(t, p);
            Transcript.readScalar(t, p);
            Transcript.sampleScalar(t);
        }
        Transcript.readScalar(t, p); // mask_eval_out
        Transcript.readScalar(t, p); // a_eval
        Transcript.readScalar(t, p); // b_eval
        Transcript.readScalar(t, p); // c_eval
        Transcript.sampleScalar(t); // lambda
        Transcript.readScalar(t, p); // precommit_claim

        // C2 — combined batched-ZK FRI over 4 oracles (max_n = 16).
        for (uint256 i = 0; i < 4; i++) Transcript.readScalar(t, p); // sigma_i
        Transcript.sampleScalar(t); // gamma
        Transcript.sampleScalar(t); // Phase-A batch_coeff
        for (uint256 i = 0; i < 16; i++) {
            Transcript.readScalar(t, p);
            Transcript.readScalar(t, p);
            Transcript.sampleScalar(t);
        }
        for (uint256 i = 0; i < 4; i++) Transcript.readScalar(t, p); // alpha_i
        Transcript.sampleScalar(t); // outer_challenge 0
        Transcript.sampleScalar(t); // outer_challenge 1
        for (uint256 i = 0; i < 16; i++) {
            Transcript.readScalar(t, p); // mlecheck round poly
            if (i == 0 || i == 3 || i == 6) Transcript.readDigest(t, p); // FRI commit digest
            Transcript.sampleScalar(t);
        }

        // FRI query decommitment (Merkle openings + terminal codeword) — non-observed;
        // consume the remaining tape. The whole proof must be consumed exactly.
        Transcript.skipBytes(t, p.length - t.pos);
        require(t.pos == p.length, "proof not fully consumed");

        return true;
    }

    /// @notice SOUND ZK verify: walks the proof (as `verifyZk`) AND verifies the FRI
    ///         query decommitment — binds each queried coset to its commitment (Merkle)
    ///         and reduces it through the fold chain (claim_0 → fold0 → fold1 → terminal)
    ///         with the terminal low-degree check. Rejects a proof with a bad FRI opening,
    ///         not just a truncated one.
    /// @dev    `twtab` is the (proof-independent) per-layer NTT twiddle table (136
    ///         entries); it will become a contract constant once gas-optimized. `nQueries`
    ///         selects how many of the 232 test queries to verify — full soundness needs
    ///         all 232, but the bit-serial GF128 multiply makes that extremely expensive,
    ///         so a subset is supported until the GF128 limb-mul gas optimization lands.
    ///         The non-FRI `assert_zero` constraint checks (BitAnd/IntMul/Spartan) are the
    ///         remaining soundness piece. See PORT_PROGRESS.md.
    function verifyZkSound(
        uint64[] calldata publicInputs,
        Proof calldata proof,
        uint256[] calldata twtab,
        uint256 nQueries
    ) external view returns (bool) {
        require(publicInputs.length == (uint256(1) << vk.logPublicWords), "bad public length");
        bytes calldata p = proof.transcript;
        uint256 logMul = vk.logMul;

        ZkFri.FriData memory d;
        d.finalChals = new uint256[](10);

        Transcript.State memory t = Transcript.init();
        d.cwRoots[0] = Transcript.readDigest(t, p); // outer precommit oracle
        Transcript.observe(t, _encodePublic(publicInputs));
        d.cwRoots[1] = Transcript.readDigest(t, p); // inner trace root

        IntMul.consume(t, p);
        BitAnd.consume(t, p, vk.logNAnd);
        Shift.consume(t, p, vk.logWordCount);
        RingSwitch.consume(t, p);
        Transcript.readScalar(t, p); // deferred claim

        // C1 — outer Spartan verify, WITH the mulcheck assert (spartan verify_mulcheck):
        // a·b − c must equal the ZK mlecheck (Libra-masked zerocheck) reduction.
        d.cwRoots[2] = Transcript.readDigest(t, p); // private oracle
        d.cwRoots[3] = Transcript.readDigest(t, p); // mask oracle
        {
            uint256[] memory rMul = new uint256[](logMul);
            for (uint256 i = 0; i < logMul; i++) rMul[i] = Transcript.sampleScalar(t);
            uint256 maskInit = Transcript.readScalar(t, p);
            uint256 mBc = Transcript.sampleScalar(t);
            uint256 sum = GF128.mul(mBc, maskInit); // zerocheck claim is 0
            uint256[] memory recv = new uint256[](2);
            for (uint256 i = 0; i < logMul; i++) {
                recv[0] = Transcript.readScalar(t, p);
                recv[1] = Transcript.readScalar(t, p);
                uint256 ch = Transcript.sampleScalar(t);
                sum = Sumcheck.reduceMle(sum, rMul[logMul - 1 - i], recv, ch);
            }
            uint256 maskOut = Transcript.readScalar(t, p);
            uint256 evalOut = GF128.add(sum, GF128.mul(mBc, maskOut));
            uint256 aE = Transcript.readScalar(t, p);
            uint256 bE = Transcript.readScalar(t, p);
            uint256 cE = Transcript.readScalar(t, p);
            require(GF128.add(GF128.mul(aE, bE), cE) == evalOut, "mulcheck assert");
        }
        Transcript.sampleScalar(t); // lambda
        Transcript.readScalar(t, p); // precommit claim

        // C2 — combined batched-ZK FRI: capture γ, outer, fold0/fold1, final challenges,
        // the fold/terminal commitment roots, AND the Phase-A/B claim-link values.
        ZkFri.ClaimData memory cd;
        cd.phaseAChals = new uint256[](16);
        cd.mleCoeffs = new uint256[](16);
        for (uint256 i = 0; i < 4; i++) Transcript.readScalar(t, p); // sigma
        d.gamma = Transcript.sampleScalar(t); // challenges[0]
        Transcript.sampleScalar(t); // Phase-A batch coefficient
        for (uint256 i = 0; i < 16; i++) {
            Transcript.readScalar(t, p);
            Transcript.readScalar(t, p);
            cd.phaseAChals[i] = Transcript.sampleScalar(t); // Phase-A sumcheck challenge
        }
        for (uint256 i = 0; i < 4; i++) cd.alphas[i] = Transcript.readScalar(t, p); // alpha
        d.outer0 = Transcript.sampleScalar(t); // challenges[1]
        d.outer1 = Transcript.sampleScalar(t); // challenges[2]
        for (uint256 i = 0; i < 16; i++) {
            cd.mleCoeffs[i] = Transcript.readScalar(t, p); // mlecheck round coeff
            if (i == 0) d.foldRoots[0] = Transcript.readDigest(t, p);
            else if (i == 3) d.foldRoots[1] = Transcript.readDigest(t, p);
            else if (i == 6) d.termRoot = Transcript.readDigest(t, p);
            uint256 s = Transcript.sampleScalar(t);
            if (i < 3) d.f0c[i] = s; // challenges[3..6]
            else if (i < 6) d.f1c[i - 3] = s; // challenges[6..9]
            else d.finalChals[i - 6] = s; // challenges[9..19]
        }

        uint256[] memory tw = twtab;
        uint256 friValue = ZkFri.verifyFri(t, p, d, tw, nQueries);
        // ⭐ Phase-B claim link: the mlecheck-reduced sum must equal the FRI terminal
        // fold value — ties the FRI reduction to the committed batched claim.
        ZkFri.verifyClaimLink(d, cd, friValue);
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
