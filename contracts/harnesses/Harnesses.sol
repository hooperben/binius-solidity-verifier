// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SHA256} from "../libraries/SHA256.sol";
import {GF128} from "../libraries/GF128.sol";
import {MerkleVerify} from "../libraries/MerkleVerify.sol";
import {Transcript} from "../libraries/Transcript.sol";
import {Word} from "../libraries/Word.sol";
import {Sumcheck} from "../libraries/Sumcheck.sol";
import {Multilinear} from "../libraries/Multilinear.sol";
import {IntMul} from "../phases/IntMul.sol";
import {BitAnd} from "../phases/BitAnd.sol";
import {Shift} from "../phases/Shift.sol";
import {RingSwitch} from "../phases/RingSwitch.sol";
import {FRI} from "../phases/FRI.sol";
import {DirectConstraintVerifier} from "../direct/DirectConstraintVerifier.sol";

/// @notice Thin external wrappers so the `internal` library functions can be
///         exercised from the test suite. Test-only; not part of the verifier.

contract SHA256Harness {
    function stdIv() external pure returns (bytes32) {
        return SHA256.STD_IV;
    }

    function compress(bytes32 state, bytes32 w0, bytes32 w1) external pure returns (bytes32) {
        return SHA256.compress(state, w0, w1);
    }
}

contract GF128Harness {
    function add(uint256 a, uint256 b) external pure returns (uint256) {
        return GF128.add(a, b);
    }

    function mul(uint256 a, uint256 b) external pure returns (uint256) {
        return GF128.mul(a, b);
    }

    function sqr(uint256 a) external pure returns (uint256) {
        return GF128.sqr(a);
    }

    function inv(uint256 a) external pure returns (uint256) {
        return GF128.inv(a);
    }
}

contract MerkleVerifyHarness {
    function customIv() external pure returns (bytes32) {
        return MerkleVerify.CUSTOM_IV;
    }

    function hashLeaf(bytes calldata leaf) external pure returns (bytes32) {
        return MerkleVerify.hashLeaf(leaf);
    }

    function hashInner(bytes32 left, bytes32 right) external pure returns (bytes32) {
        return MerkleVerify.hashInner(left, right);
    }

    function verifyPath(
        bytes32 leafHash,
        uint256 index,
        bytes32[] calldata siblings,
        bytes32 root
    ) external pure returns (bool) {
        return MerkleVerify.verifyPath(leafHash, index, siblings, root);
    }

    function computeRoot(bytes32[] calldata nodes) external pure returns (bytes32) {
        bytes32[] memory m = new bytes32[](nodes.length);
        for (uint256 i = 0; i < nodes.length; i++) {
            m[i] = nodes[i];
        }
        return MerkleVerify.computeRoot(m);
    }

    /// FRI per-query leaf check: each query's coset (16 B128 = 256 bytes) must
    /// hash (standard SHA-256 leaf hash) to the committed layer digest at its
    /// sampled index. Returns true iff all queries match.
    function checkLeaves(bytes32[] calldata layer, bytes calldata cosets, uint32[] calldata indices)
        external
        pure
        returns (bool)
    {
        for (uint256 i = 0; i < indices.length; i++) {
            bytes32 leaf = sha256(cosets[i * 256:i * 256 + 256]);
            if (leaf != layer[indices[i]]) return false;
        }
        return true;
    }
}

contract MultilinearHarness {
    function eval(uint256[] calldata evals, uint256[] calldata point)
        external
        pure
        returns (uint256)
    {
        uint256[] memory e = new uint256[](evals.length);
        for (uint256 i = 0; i < evals.length; i++) {
            e[i] = evals[i];
        }
        uint256[] memory p = new uint256[](point.length);
        for (uint256 i = 0; i < point.length; i++) {
            p[i] = point[i];
        }
        return Multilinear.eval(e, p);
    }
}

contract SumcheckHarness {
    function reduce(uint256 sum, uint256[] calldata recv, uint256 challenge)
        external
        pure
        returns (uint256)
    {
        return Sumcheck.reduce(sum, _mem(recv), challenge);
    }

    function reduceMle(uint256 eval, uint256 alpha, uint256[] calldata recv, uint256 challenge)
        external
        pure
        returns (uint256)
    {
        return Sumcheck.reduceMle(eval, alpha, _mem(recv), challenge);
    }

    function _mem(uint256[] calldata a) private pure returns (uint256[] memory m) {
        m = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; i++) {
            m[i] = a[i];
        }
    }
}

contract WordHarness {
    function shift(uint64 w, uint8 variant, uint8 amount) external pure returns (uint64) {
        return Word.shift(w, variant, amount);
    }
}

contract DirectVerifierHarness {
    function verify(uint64[] calldata vv, uint64[] calldata constants, bytes calldata data)
        external
        pure
        returns (bool)
    {
        return DirectConstraintVerifier.verify(vv, constants, data);
    }
}

contract IntMulHarness {
    /// Run phases 0–1 then consume the IntMul reduction; return the 28 IntMul
    /// challenges and the proof byte position consumed so far.
    function runThroughIntMul(uint64[] calldata publicWords, bytes calldata proof)
        external
        pure
        returns (uint256[] memory intmulChallenges, uint256 endPos)
    {
        Transcript.State memory t = Transcript.init();
        Transcript.observe(t, _encodePublic(publicWords));
        Transcript.readDigest(t, proof); // trace root
        intmulChallenges = IntMul.consume(t, proof);
        endPos = t.pos;
    }

    /// Run phases 0–1, IntMul, then BitAnd; return ALL challenges so far (28+20)
    /// and the proof cursor.
    function runThroughBitAnd(uint64[] calldata publicWords, bytes calldata proof, uint256 logNAnd)
        external
        pure
        returns (uint256[] memory allChallenges, uint256 endPos)
    {
        Transcript.State memory t = Transcript.init();
        Transcript.observe(t, _encodePublic(publicWords));
        Transcript.readDigest(t, proof); // trace root
        uint256[] memory im = IntMul.consume(t, proof);
        uint256[] memory ba = BitAnd.consume(t, proof, logNAnd);
        allChallenges = new uint256[](im.length + ba.length);
        for (uint256 i = 0; i < im.length; i++) {
            allChallenges[i] = im[i];
        }
        for (uint256 i = 0; i < ba.length; i++) {
            allChallenges[im.length + i] = ba[i];
        }
        endPos = t.pos;
    }

    /// Run phases 0–1, IntMul, BitAnd, Shift; return ALL challenges (28+20+25)
    /// and the proof cursor.
    function runThroughShift(
        uint64[] calldata publicWords,
        bytes calldata proof,
        uint256 logNAnd,
        uint256 logWordCount
    ) external pure returns (uint256[] memory allChallenges, uint256 endPos) {
        Transcript.State memory t = Transcript.init();
        Transcript.observe(t, _encodePublic(publicWords));
        Transcript.readDigest(t, proof); // trace root
        uint256[] memory im = IntMul.consume(t, proof);
        uint256[] memory ba = BitAnd.consume(t, proof, logNAnd);
        uint256[] memory sh = Shift.consume(t, proof, logWordCount);
        allChallenges = new uint256[](im.length + ba.length + sh.length);
        uint256 k = 0;
        for (uint256 i = 0; i < im.length; i++) {
            allChallenges[k++] = im[i];
        }
        for (uint256 i = 0; i < ba.length; i++) {
            allChallenges[k++] = ba[i];
        }
        for (uint256 i = 0; i < sh.length; i++) {
            allChallenges[k++] = sh[i];
        }
        endPos = t.pos;
    }

    /// Run phases 0–1 → IntMul → BitAnd → Shift → RingSwitch; return ALL
    /// challenges (28+20+25+8) and the proof cursor.
    function runThroughRingSwitch(
        uint64[] calldata publicWords,
        bytes calldata proof,
        uint256 logNAnd,
        uint256 logWordCount
    ) external pure returns (uint256[] memory allChallenges, uint256 endPos) {
        Transcript.State memory t = Transcript.init();
        Transcript.observe(t, _encodePublic(publicWords));
        Transcript.readDigest(t, proof); // trace root
        uint256[] memory im = IntMul.consume(t, proof);
        uint256[] memory ba = BitAnd.consume(t, proof, logNAnd);
        uint256[] memory sh = Shift.consume(t, proof, logWordCount);
        uint256[] memory rs = RingSwitch.consume(t, proof);
        allChallenges = new uint256[](im.length + ba.length + sh.length + rs.length);
        uint256 k = 0;
        for (uint256 i = 0; i < im.length; i++) {
            allChallenges[k++] = im[i];
        }
        for (uint256 i = 0; i < ba.length; i++) {
            allChallenges[k++] = ba[i];
        }
        for (uint256 i = 0; i < sh.length; i++) {
            allChallenges[k++] = sh[i];
        }
        for (uint256 i = 0; i < rs.length; i++) {
            allChallenges[k++] = rs[i];
        }
        endPos = t.pos;
    }

    /// Full consumption: phases 0–1 → IntMul → BitAnd → Shift → RingSwitch → FRI.
    /// Returns ALL 91 challenges and the final proof cursor (must == proof length).
    function runThroughFRI(
        uint64[] calldata publicWords,
        bytes calldata proof,
        uint256 logNAnd,
        uint256 logWordCount
    ) external pure returns (uint256[] memory allChallenges, uint256 endPos) {
        Transcript.State memory t = Transcript.init();
        Transcript.observe(t, _encodePublic(publicWords));
        Transcript.readDigest(t, proof); // trace root
        uint256[] memory im = IntMul.consume(t, proof);
        uint256[] memory ba = BitAnd.consume(t, proof, logNAnd);
        uint256[] memory sh = Shift.consume(t, proof, logWordCount);
        uint256[] memory rs = RingSwitch.consume(t, proof);
        uint256[] memory fr = FRI.consume(t, proof);
        allChallenges = new uint256[](im.length + ba.length + sh.length + rs.length + fr.length);
        uint256 k = 0;
        for (uint256 i = 0; i < im.length; i++) {
            allChallenges[k++] = im[i];
        }
        for (uint256 i = 0; i < ba.length; i++) {
            allChallenges[k++] = ba[i];
        }
        for (uint256 i = 0; i < sh.length; i++) {
            allChallenges[k++] = sh[i];
        }
        for (uint256 i = 0; i < rs.length; i++) {
            allChallenges[k++] = rs[i];
        }
        for (uint256 i = 0; i < fr.length; i++) {
            allChallenges[k++] = fr[i];
        }
        endPos = t.pos;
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

contract VerifierPhaseHarness {
    /// Phases 0–1: observe public inputs, read the trace Merkle root, sample the
    /// first Fiat–Shamir challenge. Mirrors IOPVerifier::verify steps 1–2 + the
    /// first sample in verify_intmul_reduction.
    function runPhase01(uint64[] calldata publicWords, bytes calldata proof)
        external
        pure
        returns (bytes32 traceRoot, uint256 firstChallenge)
    {
        Transcript.State memory t = Transcript.init();
        Transcript.observe(t, _encodePublic(publicWords));
        traceRoot = Transcript.readDigest(t, proof);
        firstChallenge = Transcript.sampleScalar(t);
    }

    /// encode_public: serialize the public words little-endian. Each pair packs to
    /// a B128 `(w1<<64)|w0`; its 16-LE bytes == w0_LE(8)‖w1_LE(8), so concatenating
    /// each u64's 8 LE bytes yields the identical observed byte stream.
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

contract TranscriptHarness {
    /// Run the challenger: init -> (optionally) observe `observed` -> sample `n`
    /// GF(2^128) scalars. Returns the scalar stream.
    function sampleScalars(bytes calldata observed, uint256 n)
        external
        pure
        returns (uint256[] memory out)
    {
        Transcript.State memory t = Transcript.init();
        if (observed.length > 0) {
            Transcript.observe(t, observed);
        }
        out = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = Transcript.sampleScalar(t);
        }
    }

    /// Replays the fixed B0 conformance script (must match
    /// examples/challenger_dump.rs exactly) and returns all sampled outputs.
    function runChallengerScript()
        external
        pure
        returns (
            bytes16 s0,
            bytes16 s1,
            bytes16 s2,
            bytes16 s3,
            bytes16 s4,
            uint32 b0,
            uint32 b1
        )
    {
        Transcript.State memory t = Transcript.init();
        s0 = _b16(Transcript.sample(t, 16));
        s1 = _b16(Transcript.sample(t, 16));
        s2 = _b16(Transcript.sample(t, 16));
        Transcript.observe(t, hex"0102030405");
        s3 = _b16(Transcript.sample(t, 16));
        b0 = Transcript.sampleBits(t, 20);
        bytes memory obs2 = new bytes(32);
        for (uint256 i = 0; i < 32; i++) {
            obs2[i] = 0xab;
        }
        Transcript.observe(t, obs2);
        s4 = _b16(Transcript.sample(t, 16));
        b1 = Transcript.sampleBits(t, 10);
    }

    function _b16(bytes memory b) private pure returns (bytes16 r) {
        assembly ("memory-safe") {
            r := mload(add(b, 0x20))
        }
    }

    /// Replays the fixed B1 reader script (mirror of examples/reader_dump.rs):
    /// read 3 message scalars + a digest, sample, read 1 scalar, sample.
    function runReaderScript(bytes calldata proof)
        external
        pure
        returns (
            uint256[] memory scalars,
            bytes32 digest,
            uint256 c0,
            uint256 extra,
            uint256 c1,
            uint256 endPos
        )
    {
        Transcript.State memory t = Transcript.init();
        scalars = Transcript.readScalars(t, proof, 3);
        digest = Transcript.readDigest(t, proof);
        c0 = Transcript.sampleScalar(t);
        extra = Transcript.readScalar(t, proof);
        c1 = Transcript.sampleScalar(t);
        endPos = t.pos;
    }
}
