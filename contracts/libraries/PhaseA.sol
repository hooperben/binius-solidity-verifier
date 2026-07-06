// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Transcript} from "./Transcript.sol";
import {GF128} from "./GF128.sol";
import {Sumcheck} from "./Sumcheck.sol";
import {WiringMle} from "./WiringMle.sol";
import {SpartanTransparent} from "./SpartanTransparent.sol";
import {RsEq} from "./RsEq.sol";
import {IntMul} from "../phases/IntMul.sol";
import {BitAnd} from "../phases/BitAnd.sol";
import {Shift} from "../phases/Shift.sol";
import {RingSwitch} from "../phases/RingSwitch.sol";

/// ⭐ The combined-ZK-FRI PHASE-A assert (basefold_channel.rs:235), as a shared library:
/// sumcheck_reduced_eval == Σ_i α_i·teval_i·padEq_i batched by the Phase-A coefficient.
/// Walks the proof capturing every FS input, computes all four transparent evals
/// (trace = rs_eq + rsBc·pubcheckEq; mask = libra; precommit/private = wiring MLE) +
/// public_eval, derives the private claim, masks (σ/γ), threads the batched sumcheck,
/// and requires LHS == RHS. Keccak-specialized (logNAnd=11, logWordCount=11, logMul=16;
/// oracle dims [11,10,16,9]; relation order [trace, precommit, private, mask]).
/// Conformance: test/zk-phasea-onchain.test.ts (real proof, on-chain publics).
library PhaseA {
    struct Cap {
        uint256[] shiftChals; // 25: 2 lambdas + sc1(12) + sc2(11)
        uint256[] rsChals; // 8: 7 r_double_prime + rs batch coeff
        uint256 deferredClaim; // trace relation claim
        uint256[] rMulcheck; // 16 mulcheck zerocheck point samples
        uint256 maskEvalInit; // initial Libra mask eval read (mlecheck_zk)
        uint256 mlecheckBc; // mlecheck_zk batch challenge
        uint256[] c1Coeffs; // 32: 2 degree-2 round coeffs per C1 mlecheck round
        uint256[] rxSamples; // 16 C1 mlecheck samples (binding order)
        uint256 maskEvalOut; // mask relation claim
        uint256 aEval;
        uint256 bEval;
        uint256 cEval;
        uint256 lambda;
        uint256 precommitClaim;
        uint256[4] sigmas;
        uint256 gamma;
        uint256 bc; // Phase-A batch coefficient
        uint256[] paCoeffs; // 32: 2 per Phase-A round
        uint256[] paChals; // 16 Phase-A sumcheck challenges (binding order)
        uint256[4] alphas; // oracle order [precommit, trace, private, mask]
    }

    /// ⭐ The outer-Spartan MULCHECK assert, on-chain (spartan lib.rs verify_mulcheck):
    /// a·b − c − eval_out == 0, where eval_out is the ZK mlecheck reduction:
    ///   sum = 0 + mlecheckBc·maskEvalInit
    ///   16 rounds: sum ← reduceMle(sum, r_mulcheck[15−r], [c0,c1], chal_r)
    ///   eval_out = sum ⊕ mlecheckBc·maskEvalOut
    /// Reverts if the multiplication-constraint reduction is inconsistent.
    function mulcheckAssert(uint64[] calldata publicWords, bytes calldata proof)
        internal
        pure
        returns (uint256 evalOut, uint256 abc)
    {
        Cap memory c = walk(publicWords, proof);
        uint256 sum = GF128.mul(c.mlecheckBc, c.maskEvalInit); // batch_eval (claim = 0)
        uint256[] memory recv = new uint256[](2);
        for (uint256 r = 0; r < 16; r++) {
            recv[0] = c.c1Coeffs[2 * r];
            recv[1] = c.c1Coeffs[2 * r + 1];
            sum = Sumcheck.reduceMle(sum, c.rMulcheck[15 - r], recv, c.rxSamples[r]);
        }
        evalOut = GF128.add(sum, GF128.mul(c.mlecheckBc, c.maskEvalOut));
        abc = GF128.add(GF128.mul(c.aEval, c.bEval), c.cEval);
        require(abc == evalOut, "mulcheck assert");
    }

    /// Partial private-segment accumulation over records [start, start+count) of one
    /// operand blob (blobIdx ∈ {3,4,5}). The EDR simulator dies on the full 170k-record
    /// private eval in a single call; on a real node the single-call path (`runPhaseA`)
    /// is the target. Partial sums XOR together (GF(2) linearity).
    function privateAcc(
        uint64[] calldata publicWords,
        bytes calldata proof,
        bytes calldata wiring,
        uint256[10] calldata wOff,
        uint256 blobIdx,
        uint256 start,
        uint256 count
    ) internal pure returns (uint256 acc) {
        Cap memory c = walk(publicWords, proof);
        uint256[] memory point = _reverse(c.paChals);
        uint256[] memory rxT = WiringMle.eqTensor(_reverse(c.rxSamples));
        uint256[] memory ryT = WiringMle.eqTensor(point);
        bytes calldata blob = wiring[wOff[blobIdx]:wOff[blobIdx + 1]];
        for (uint256 i = start; i < start + count; i++) {
            uint256 rec;
            assembly ("memory-safe") {
                rec := shr(224, calldataload(add(blob.offset, mul(i, 4))))
            }
            acc = GF128.add(acc, GF128.mul(rxT[rec >> 16], ryT[rec & 0xffff]));
        }
    }

    function walk(uint64[] calldata publicWords, bytes calldata proof)
        internal
        pure
        returns (Cap memory c)
    {
        c.rMulcheck = new uint256[](16);
        c.c1Coeffs = new uint256[](32);
        c.rxSamples = new uint256[](16);
        c.paCoeffs = new uint256[](32);
        c.paChals = new uint256[](16);

        Transcript.State memory t = Transcript.init();
        Transcript.readDigest(t, proof); // precommit root
        Transcript.observe(t, _encodePublic(publicWords));
        Transcript.readDigest(t, proof); // trace root
        IntMul.consume(t, proof);
        BitAnd.consume(t, proof, 11);
        c.shiftChals = Shift.consume(t, proof, 11);
        c.rsChals = RingSwitch.consume(t, proof);
        c.deferredClaim = Transcript.readScalar(t, proof);

        // C1 — outer Spartan.
        Transcript.readDigest(t, proof); // private root
        Transcript.readDigest(t, proof); // mask root
        for (uint256 i = 0; i < 16; i++) c.rMulcheck[i] = Transcript.sampleScalar(t);
        c.maskEvalInit = Transcript.readScalar(t, proof);
        c.mlecheckBc = Transcript.sampleScalar(t);
        for (uint256 i = 0; i < 16; i++) {
            c.c1Coeffs[2 * i] = Transcript.readScalar(t, proof);
            c.c1Coeffs[2 * i + 1] = Transcript.readScalar(t, proof);
            c.rxSamples[i] = Transcript.sampleScalar(t);
        }
        c.maskEvalOut = Transcript.readScalar(t, proof);
        c.aEval = Transcript.readScalar(t, proof);
        c.bEval = Transcript.readScalar(t, proof);
        c.cEval = Transcript.readScalar(t, proof);
        c.lambda = Transcript.sampleScalar(t);
        c.precommitClaim = Transcript.readScalar(t, proof);

        // C2 — Phase A.
        for (uint256 i = 0; i < 4; i++) c.sigmas[i] = Transcript.readScalar(t, proof);
        c.gamma = Transcript.sampleScalar(t);
        c.bc = Transcript.sampleScalar(t);
        for (uint256 i = 0; i < 16; i++) {
            c.paCoeffs[2 * i] = Transcript.readScalar(t, proof);
            c.paCoeffs[2 * i + 1] = Transcript.readScalar(t, proof);
            c.paChals[i] = Transcript.sampleScalar(t);
        }
        for (uint256 i = 0; i < 4; i++) c.alphas[i] = Transcript.readScalar(t, proof);
        // Walk stops here: the Phase-A assert uses nothing past the α reads.
    }

    function assembleWithPriv(
        Cap memory c,
        bytes calldata wiring,
        uint256[10] calldata wOff,
        uint256[] memory publics,
        uint256 tevalPriv
    ) internal pure returns (uint256 lhs, uint256 rhs) {
        // Variable-indexed points.
        uint256[] memory point = _reverse(c.paChals);
        uint256[] memory rX = _reverse(c.rxSamples);
        uint256[] memory rxT = WiringMle.eqTensor(rX); // 2^16

        // --- the four transparent evals ---
        uint256 tevalTrace;
        {
            uint256[] memory rY = new uint256[](11); // reverse(sc2)
            for (uint256 i = 0; i < 11; i++) rY[i] = c.shiftChals[24 - i];
            uint256[] memory evalPtHigh = _slice(rY, 1, 10);
            uint256[] memory pubPt = _slice(rY, 1, 6);
            uint256[] memory rdp = _slice(c.rsChals, 0, 7);
            uint256[] memory q10 = _slice(point, 0, 10);
            tevalTrace = GF128.add(
                RsEq.evalRsEq(evalPtHigh, q10, WiringMle.eqTensor(rdp)),
                GF128.mul(c.rsChals[7], SpartanTransparent.pubcheckEq(pubPt, q10))
            );
        }
        uint256 tevalMask =
            SpartanTransparent.libraEval(rX, _slice(point, 0, 2), _slice(point, 2, 7), 16, 2);
        uint256 tevalPre = WiringMle.evalSegment(
            wiring[wOff[0]:wOff[1]],
            wiring[wOff[1]:wOff[2]],
            wiring[wOff[2]:wOff[3]],
            c.lambda,
            rxT,
            WiringMle.eqTensor(_slice(point, 0, 11))
        );
        uint256 publicEval = WiringMle.evalSegment(
            wiring[wOff[6]:wOff[7]],
            wiring[wOff[7]:wOff[8]],
            wiring[wOff[8]:wOff[9]],
            c.lambda,
            rxT,
            publics
        );

        // --- claims (relation order [trace, precommit, private, mask]) ---
        uint256 privateClaim = GF128.add(
            GF128.add(
                GF128.add(c.aEval, GF128.mul(c.lambda, GF128.add(c.bEval, GF128.mul(c.lambda, c.cEval)))),
                publicEval
            ),
            c.precommitClaim
        );

        // --- LHS: mask claims, batch, thread the Phase-A sumcheck ---
        {
            uint256[4] memory sp;
            sp[0] = GF128.extrapolateLine(c.deferredClaim, c.sigmas[0], c.gamma);
            sp[1] = GF128.extrapolateLine(c.precommitClaim, c.sigmas[1], c.gamma);
            sp[2] = GF128.extrapolateLine(privateClaim, c.sigmas[2], c.gamma);
            sp[3] = GF128.extrapolateLine(c.maskEvalOut, c.sigmas[3], c.gamma);
            lhs = _horner4(sp, c.bc);
            uint256[] memory recv = new uint256[](2);
            for (uint256 r = 0; r < 16; r++) {
                recv[0] = c.paCoeffs[2 * r];
                recv[1] = c.paCoeffs[2 * r + 1];
                lhs = Sumcheck.reduce(lhs, recv, c.paChals[r]);
            }
        }

        // --- RHS: contributions (α in oracle order → relation order [1,0,2,3]) ---
        {
            uint256[4] memory contribs;
            contribs[0] = GF128.mul(GF128.mul(c.alphas[1], tevalTrace), _padEq(point, 10));
            contribs[1] = GF128.mul(GF128.mul(c.alphas[0], tevalPre), _padEq(point, 11));
            contribs[2] = GF128.mul(GF128.mul(c.alphas[2], tevalPriv), _padEq(point, 16));
            contribs[3] = GF128.mul(GF128.mul(c.alphas[3], tevalMask), _padEq(point, 9));
            rhs = _horner4(contribs, c.bc);
        }
        require(lhs == rhs, "Phase-A assert");
    }

    /// ∏_{j=n..16}(1 ⊕ point[j]) — eq-to-zero over the padding coordinates.
    function _padEq(uint256[] memory point, uint256 n) private pure returns (uint256 acc) {
        acc = 1;
        for (uint256 j = n; j < point.length; j++) {
            acc = GF128.mul(acc, GF128.add(1, point[j]));
        }
    }

    /// evaluate_univariate([s0..s3], x) — Horner, highest coefficient first.
    function _horner4(uint256[4] memory s, uint256 x) private pure returns (uint256 acc) {
        acc = s[3];
        acc = GF128.add(GF128.mul(acc, x), s[2]);
        acc = GF128.add(GF128.mul(acc, x), s[1]);
        acc = GF128.add(GF128.mul(acc, x), s[0]);
    }

    function _reverse(uint256[] memory a) private pure returns (uint256[] memory out) {
        out = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; i++) out[i] = a[a.length - 1 - i];
    }

    function _slice(uint256[] memory a, uint256 start, uint256 len)
        private
        pure
        returns (uint256[] memory out)
    {
        out = new uint256[](len);
        for (uint256 i = 0; i < len; i++) out[i] = a[start + i];
    }

    function _mem(uint256[] calldata a) private pure returns (uint256[] memory out) {
        out = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; i++) out[i] = a[i];
    }

    function _encodePublic(uint64[] calldata pub) internal pure returns (bytes memory out) {
        out = new bytes(pub.length * 8);
        for (uint256 i = 0; i < pub.length; i++) {
            uint64 wv = pub[i];
            for (uint256 b = 0; b < 8; b++) {
                out[i * 8 + b] = bytes1(uint8(wv >> (8 * b)));
            }
        }
    }
}
