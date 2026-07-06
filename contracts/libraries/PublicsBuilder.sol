// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Transcript} from "./Transcript.sol";
import {GF128} from "./GF128.sol";
import {WiringMle} from "./WiringMle.sol";
import {Lagrange} from "./Lagrange.sol";
import {Multilinear} from "./Multilinear.sol";
import {MonsterEval} from "./MonsterEval.sol";
import {IntMul} from "../phases/IntMul.sol";
import {BitAnd} from "../phases/BitAnd.sol";
import {Shift} from "../phases/Shift.sol";
import {RingSwitch} from "../phases/RingSwitch.sol";

/// ⭐ On-chain reconstruction of the OUTER PUBLIC VECTOR — binds the Phase-A assert's
/// last input BY CONSTRUCTION. publics[2048] = [constants(383, VK data) |
/// encodePublic(64) | inner-walk read+sample values in op order (968, Transcript
/// recording) | derived(193: BitAnd fold publics + l~ Lagrange + monster +
/// rsBc*pubcheck) | zeros]. Conformance: zk-publics-builder.test.ts (all 2048 ==
/// upstream InstanceGenerator). Keccak-specialized (logNAnd=11, logWordCount=11).
library PublicsBuilder {
    function build(
        uint64[] calldata publicWords,
        bytes calldata proof,
        uint256[] calldata constants,
        uint256[] calldata domain,
        bytes calldata shiftBlobs,
        uint256[4] calldata shiftOff
    ) internal pure returns (uint256[] memory out) {
        out = new uint256[](2048);
        for (uint256 i = 0; i < 383; i++) out[i] = constants[i];
        for (uint256 i = 0; i < 64; i++) {
            out[383 + i] =
                (uint256(publicWords[2 * i + 1]) << 64) | uint256(publicWords[2 * i]);
        }

        // --- inner walk with op-order recording ---
        Transcript.State memory t = Transcript.init();
        Transcript.startRecording(t, 970);
        Transcript.readDigest(t, proof); // precommit root (oracle — not an inout)
        Transcript.observe(t, _encodePublic(publicWords));
        Transcript.readDigest(t, proof); // trace root (oracle)
        uint256[] memory imChals = IntMul.consume(t, proof);
        uint256[] memory baChals = BitAnd.consume(t, proof, 11);
        uint256[] memory shChals = Shift.consume(t, proof, 11);
        uint256[] memory rsChals = RingSwitch.consume(t, proof);
        Transcript.readScalar(t, proof); // deferred (decrypted) claim
        require(t.recN == 968, "inout count");
        for (uint256 i = 0; i < 968; i++) out[447 + i] = t.rec[i];
        imChals; // silence: IntMul challenges not needed for the derived section

        // --- derived section [1415..1608) ---
        // BitAnd.consume chals = [nBig(8) zerocheck, z, 11 sumcheck] ⇒ z = chals[8].
        uint256 z = baChals[8];
        uint256 di = 1415;
        {
            // extrapolate_over_subspace publics: alive sequence
            // [p64, p65, (t65, p66), (t66, p67), ..., (t126, p127), t127].
            uint256[] memory terms = new uint256[](128);
            uint256[] memory prods = new uint256[](129);
            prods[0] = 1;
            for (uint256 i = 0; i < 128; i++) {
                terms[i] = z ^ domain[i];
                prods[i + 1] = GF128.mul(prods[i], terms[i]);
            }
            out[di++] = prods[64];
            out[di++] = prods[65];
            for (uint256 i = 65; i < 127; i++) {
                out[di++] = terms[i];
                out[di++] = prods[i + 1];
            }
            out[di++] = terms[127];
        }
        uint256[] memory dom64 = new uint256[](64);
        for (uint256 i = 0; i < 64; i++) dom64[i] = domain[i];
        uint256[] memory lTilde = Lagrange.evals(dom64, z);
        for (uint256 i = 0; i < 64; i++) out[di++] = lTilde[i];

        // monster (shift check_eval public value)
        {
            uint256[] memory rJ = new uint256[](6);
            uint256[] memory rS = new uint256[](6);
            // shift chals = [2 lambdas, sc1(12), sc2(11)]; r_jr_s = reverse(sc1),
            // r_j = first 6, r_s = last 6.
            for (uint256 i = 0; i < 6; i++) {
                rJ[i] = shChals[13 - i]; // reverse(sc1)[0..6) = chals[13..7]
                rS[i] = shChals[7 - i]; // reverse(sc1)[6..12) = chals[7..2]
            }
            uint256[] memory rxp = new uint256[](11);
            for (uint256 i = 0; i < 11; i++) rxp[i] = baChals[19 - i]; // reverse(sumcheck)
            uint256[] memory rY = new uint256[](11);
            for (uint256 i = 0; i < 11; i++) rY[i] = shChals[24 - i]; // reverse(sc2)
            uint256[8] memory h = MonsterEval.hOp(lTilde, rJ, rS);
            out[di++] = MonsterEval.monster(
                shiftBlobs,
                shiftOff,
                shChals[0], // bitand lambda
                WiringMle.eqTensor(rxp),
                WiringMle.eqTensor(rY),
                rS,
                h
            );
        }

        // rsBc · pubcheck_claim (MLE of the public elems at r_y[1..7])
        {
            uint256[] memory elems = new uint256[](64);
            for (uint256 i = 0; i < 64; i++) elems[i] = out[383 + i];
            uint256[] memory pt = new uint256[](6);
            for (uint256 i = 0; i < 6; i++) pt[i] = shChals[23 - i]; // reverse(sc2)[1..7)
            out[di++] = GF128.mul(rsChals[7], Multilinear.eval(elems, pt));
        }
        require(di == 1608, "derived count");
    }

    function _encodePublic(uint64[] calldata pub) internal pure returns (bytes memory o) {
        o = new bytes(pub.length * 8);
        for (uint256 i = 0; i < pub.length; i++) {
            uint64 wv = pub[i];
            for (uint256 b = 0; b < 8; b++) {
                o[i * 8 + b] = bytes1(uint8(wv >> (8 * b)));
            }
        }
    }
}
