// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Transcript} from "./Transcript.sol";
import {MerkleVerify} from "./MerkleVerify.sol";
import {GF128} from "./GF128.sol";
import {FriFold} from "./FriFold.sol";
import {Sumcheck} from "./Sumcheck.sol";

/// @title ZkFri — sound combined-ZK FRI decommitment verification
/// @notice Verifies the FRI query phase of the Binius64 ZK verifier: binds each
///         queried coset to its commitment (Merkle path → shared layer → root) AND
///         reduces it through the fold chain (claim_0 → fold0 → fold1 → terminal) with
///         claim-consistency at every hop, plus the terminal repetition (low-degree)
///         check. Keccak-specialized: 4 codeword oracles (coset 2 B128, lifts
///         [5,6,0,7], branch [4,3,9,2]), 2 fold oracles (arity 3, coset 8 B128),
///         terminal 2048 B128 (n_final=10, log_inv_rate=1), 232 test queries.
///
/// @dev    Gas: uses the bit-serial GF128.mul; verifying all 232 queries + the terminal
///         repetition is very expensive (correctness-first). Callers may verify a subset
///         of queries for now; the terminal low-degree fold is global (all 2048 values).
library ZkFri {
    uint256 internal constant N_QUERIES = 232;

    /// The FS-derived FRI challenges + the 7 commitment roots the query phase binds to.
    struct FriData {
        uint256 gamma; // challenges[0]: shared codeword-oracle fold challenge
        uint256 outer0; // challenges[1]
        uint256 outer1; // challenges[2]
        uint256[3] f0c; // challenges[3..6]: fold0
        uint256[3] f1c; // challenges[6..9]: fold1
        uint256[] finalChals; // challenges[9..19]: terminal (length 10)
        bytes32[4] cwRoots; // codeword oracle roots [precommit, trace, private, mask]
        bytes32[2] foldRoots; // fold oracle roots (C2 mlecheck commits {0,3})
        bytes32 termRoot; // terminal codeword root (C2 mlecheck commit 6)
    }

    /// Values captured from the FS walk that feed the Phase-B claim link
    /// (`final_sumcheck_value == final_fri_value`, basefold_channel.rs:272).
    struct ClaimData {
        uint256[] phaseAChals; // 16 Phase-A batched-sumcheck challenges, binding order
        uint256[4] alphas; // per-oracle evaluations at the challenge point (read order)
        uint256[] mleCoeffs; // 16 mlecheck degree-1 round coefficients
    }

    /// ⭐ The ZK verifier's claim-binding soundness assert: recompute
    /// `final_sumcheck_value` and require it equals the FRI terminal fold value.
    ///   s' = Σ_i eqTensor(outer)[i]·α_i·∏_{j∈[n_i, n_i+lift_i)}(1 ⊕ point[j])
    ///   (point = Phase-A challenges reversed; oracle dims n_i=[11,10,16,9],
    ///    lifts=[5,6,0,7], the keccak specialization)
    /// then 16 mlecheck rounds: sum ← reduceMle(sum, point[15−r], [coeff_r], chal_r)
    /// where chal_r is the C2 std-round sample (fold0/fold1/final challenges in order).
    /// Ties the entire FRI reduction to the committed batched evaluation claim.
    function verifyClaimLink(FriData memory d, ClaimData memory c, uint256 friValue)
        internal
        pure
    {
        uint256 n = c.phaseAChals.length; // 16
        // Binding-order challenges → variable-indexed point (low-to-high).
        uint256[] memory point = new uint256[](n);
        for (uint256 i = 0; i < n; i++) point[i] = c.phaseAChals[n - 1 - i];

        // eq tensor over the outer batching challenges (oracle order).
        uint256 a0 = GF128.add(1, d.outer0);
        uint256 a1 = GF128.add(1, d.outer1);
        uint256[4] memory tensor;
        tensor[0] = GF128.mul(a0, a1);
        tensor[1] = GF128.mul(d.outer0, a1);
        tensor[2] = GF128.mul(a0, d.outer1);
        tensor[3] = GF128.mul(d.outer0, d.outer1);

        // s' = Σ_i eq_i · α_i · eq_ind_zero(point[n_i..][..lift_i])
        uint256[4] memory nI = [uint256(11), 10, 16, 9];
        uint256[4] memory lift = [uint256(5), 6, 0, 7];
        uint256 sum;
        for (uint256 i = 0; i < 4; i++) {
            uint256 padEq = 1;
            for (uint256 j = 0; j < lift[i]; j++) {
                padEq = GF128.mul(padEq, GF128.add(1, point[nI[i] + j]));
            }
            sum = GF128.add(sum, GF128.mul(GF128.mul(tensor[i], c.alphas[i]), padEq));
        }

        // Thread the 16 degree-1 mlecheck rounds (high-to-low binding).
        uint256[] memory recv = new uint256[](1);
        for (uint256 r = 0; r < n; r++) {
            recv[0] = c.mleCoeffs[r];
            uint256 chal = r < 3 ? d.f0c[r] : (r < 6 ? d.f1c[r - 3] : d.finalChals[r - 6]);
            sum = Sumcheck.reduceMle(sum, point[n - 1 - r], recv, chal);
        }
        require(sum == friValue, "sumcheck vs fri link");
    }

    /// Verify the FRI decommitment for the first `nq` queries. `t` must be positioned at
    /// the query-index sampling point (i.e. right after the C2 mlecheck rounds). Reverts
    /// on any Merkle, claim-consistency, or low-degree failure. Returns the final FRI
    /// value (the repetition codeword's fold) for the Phase-B claim link.
    function verifyFri(
        Transcript.State memory t,
        bytes calldata proof,
        FriData memory d,
        uint256[] memory twtab,
        uint256 nq
    ) internal pure returns (uint256 finalValue) {
        uint256[] memory idxs = new uint256[](nq);
        for (uint256 q = 0; q < nq; q++) idxs[q] = Transcript.sampleBits(t, 17);

        // --- codeword oracles: Merkle-bind + collect the 2-B128 cosets ---
        uint256[] memory cw = new uint256[](nq * 8);
        uint256[4] memory logLift = [uint256(5), 6, 0, 7];
        uint256[4] memory bl = [uint256(4), 3, 9, 2];
        for (uint256 oi = 0; oi < 4; oi++) {
            bytes32[] memory layer = _readLayer(t, proof);
            require(_root(layer) == d.cwRoots[oi], "cw layer root");
            for (uint256 q = 0; q < nq; q++) {
                bytes calldata cb = Transcript.decReadRaw(t, proof, 32);
                cw[q * 8 + oi * 2] = Transcript.le16(cb, 0);
                cw[q * 8 + oi * 2 + 1] = Transcript.le16(cb, 16);
                _verifyPath(t, proof, sha256(cb), idxs[q] >> logLift[oi], bl[oi], layer);
            }
            Transcript.skipBytes(t, (N_QUERIES - nq) * (32 + bl[oi] * 32));
        }

        // --- fold oracles: Merkle-bind + collect the 8-B128 cosets ---
        uint256[] memory f0 = _readFold(t, proof, idxs, d.foldRoots[0], nq, 3, 6);
        uint256[] memory f1 = _readFold(t, proof, idxs, d.foldRoots[1], nq, 6, 3);

        // --- terminal codeword: Merkle-bind (verify_vector) + collect all 2048 values ---
        uint256[] memory term = _readTerminal(t, proof, d.termRoot);

        // --- thread each query through the fold chain (claim-consistency) ---
        _thread(cw, f0, f1, idxs, term, d, twtab);

        // --- terminal low-degree: both cosets must fold equal ---
        uint256 v0 = FriFold.foldChunk(_slice(term, 0, 1024), d.finalChals, twtab, 11, 0);
        uint256 v1 = FriFold.foldChunk(_slice(term, 1024, 1024), d.finalChals, twtab, 11, 1);
        require(v0 == v1, "terminal repetition");
        finalValue = v0; // final_fri_value (repetition_codeword[0])
    }

    /// Read a shared Merkle layer (256 digests) from the decommitment.
    function _readLayer(Transcript.State memory t, bytes calldata proof)
        private
        pure
        returns (bytes32[] memory layer)
    {
        layer = new bytes32[](256);
        for (uint256 i = 0; i < 256; i++) layer[i] = Transcript.decReadDigest(t, proof);
    }

    /// Fold a layer to its root on a copy (computeRoot mutates its input).
    function _root(bytes32[] memory layer) private pure returns (bytes32) {
        bytes32[] memory copyv = new bytes32[](layer.length);
        for (uint256 i = 0; i < layer.length; i++) copyv[i] = layer[i];
        return MerkleVerify.computeRoot(copyv);
    }

    /// Verify a queried leaf folds through its branch to `layer` at the expected slot.
    function _verifyPath(
        Transcript.State memory t,
        bytes calldata proof,
        bytes32 leaf,
        uint256 ii,
        uint256 bl,
        bytes32[] memory layer
    ) private pure {
        uint256 expectedPos = ii >> bl;
        bytes32 node = leaf;
        for (uint256 b = 0; b < bl; b++) {
            bytes32 sib = Transcript.decReadDigest(t, proof);
            node = (ii & 1 == 0) ? MerkleVerify.hashInner(node, sib) : MerkleVerify.hashInner(sib, node);
            ii >>= 1;
        }
        require(node == layer[expectedPos], "cw path");
    }

    /// Read one fold oracle: bind its layer, then per query verify the coset's Merkle
    /// path (coset_index = idx >> idxShift, branch length `bl`) and collect its 8 values.
    function _readFold(
        Transcript.State memory t,
        bytes calldata proof,
        uint256[] memory idxs,
        bytes32 root,
        uint256 nq,
        uint256 idxShift,
        uint256 bl
    ) private pure returns (uint256[] memory f) {
        f = new uint256[](nq * 8);
        bytes32[] memory layer = _readLayer(t, proof);
        require(_root(layer) == root, "fold layer root");
        for (uint256 q = 0; q < nq; q++) {
            bytes calldata cb = Transcript.decReadRaw(t, proof, 128); // 8 B128
            for (uint256 k = 0; k < 8; k++) f[q * 8 + k] = Transcript.le16(cb, k * 16);
            _verifyPath(t, proof, sha256(cb), idxs[q] >> idxShift, bl, layer);
        }
        Transcript.skipBytes(t, (N_QUERIES - nq) * (128 + bl * 32));
    }

    /// Read the terminal codeword in full and bind it to its commitment. Per upstream
    /// `verify_vector` (batch_size = 1<<n_final = 1024), the tree has 2 leaves, each
    /// sha256(1024 values = 16384 bytes); root = hashInner(leaf0, leaf1).
    function _readTerminal(Transcript.State memory t, bytes calldata proof, bytes32 root)
        private
        pure
        returns (uint256[] memory term)
    {
        bytes calldata cb = Transcript.decReadRaw(t, proof, 32768); // 2048 B128
        term = new uint256[](2048);
        for (uint256 i = 0; i < 2048; i++) term[i] = Transcript.le16(cb, i * 16);
        bytes32 leaf0 = sha256(cb[0:16384]);
        bytes32 leaf1 = sha256(cb[16384:32768]);
        require(MerkleVerify.hashInner(leaf0, leaf1) == root, "terminal root");
    }

    /// Thread each query claim_0 → fold0 → fold1 → terminal, asserting consistency.
    function _thread(
        uint256[] memory cw,
        uint256[] memory f0,
        uint256[] memory f1,
        uint256[] memory idxs,
        uint256[] memory term,
        FriData memory d,
        uint256[] memory twtab
    ) private pure {
        uint256 a0 = GF128.add(1, d.outer0);
        uint256 a1 = GF128.add(1, d.outer1);
        uint256[4] memory tensor;
        tensor[0] = GF128.mul(a0, a1);
        tensor[1] = GF128.mul(d.outer0, a1);
        tensor[2] = GF128.mul(a0, d.outer1);
        tensor[3] = GF128.mul(d.outer0, d.outer1);
        uint256[] memory f0c = _mem3(d.f0c);
        uint256[] memory f1c = _mem3(d.f1c);
        for (uint256 q = 0; q < idxs.length; q++) {
            uint256 idx = idxs[q];
            uint256 claim0;
            for (uint256 i = 0; i < 4; i++) {
                uint256 fo =
                    GF128.extrapolateLine(cw[q * 8 + 2 * i], cw[q * 8 + 2 * i + 1], d.gamma);
                claim0 = GF128.add(claim0, GF128.mul(fo, tensor[i]));
            }
            require(claim0 == f0[q * 8 + (idx & 7)], "claim0 vs fold0");
            uint256 claim1 = FriFold.foldChunk(_slice(f0, q * 8, 8), f0c, twtab, 17, idx >> 3);
            require(claim1 == f1[q * 8 + ((idx >> 3) & 7)], "claim1 vs fold1");
            uint256 claim2 = FriFold.foldChunk(_slice(f1, q * 8, 8), f1c, twtab, 14, idx >> 6);
            require(claim2 == term[idx >> 6], "claim2 vs terminal");
        }
    }

    function _slice(uint256[] memory src, uint256 start, uint256 len)
        private
        pure
        returns (uint256[] memory dst)
    {
        dst = new uint256[](len);
        for (uint256 i = 0; i < len; i++) dst[i] = src[start + i];
    }

    function _mem3(uint256[3] memory src) private pure returns (uint256[] memory dst) {
        dst = new uint256[](3);
        for (uint256 i = 0; i < 3; i++) dst[i] = src[i];
    }
}
