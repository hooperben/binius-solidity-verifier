// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GF128} from "./GF128.sol";

/// @title WiringMle — Spartan wiring-matrix MLE evaluation
/// @notice Evaluates the wiring transparent polynomial
///           teval_seg(λ, r_x, r_y) = acc_a + λ·acc_b + λ²·acc_c,
///           acc_op = Σ_{(ci,wi) ∈ refs_seg,op} rxTensor[ci] · ryTensor[wi]
///         — the sparse-sum form of upstream `evaluate_segment_wiring_mle`
///         (r_x^⊤(M_A + λM_B + λ²M_C) restricted to a witness segment). The wiring
///         refs are circuit constants, passed as packed blobs of 4-byte records
///         (constraint index u16 BE | wire index u16 BE), one blob per operand.
/// @dev    `evalPublic` is the same sum with ryTensor replaced by the outer public
///         values (upstream `evaluate_wiring_mle_public`). Correctness-first: the
///         bit-serial GF128.mul makes large segments expensive (gas opt deferred).
library WiringMle {
    /// eq_ind_partial_eval: tensor[i] = ∏_j (bit_j(i) == 1 ? point[j] : 1 ⊕ point[j]).
    /// Standard doubling build, low coordinate = bit 0.
    function eqTensor(uint256[] memory point) internal pure returns (uint256[] memory t) {
        uint256 n = point.length;
        t = new uint256[](1 << n);
        t[0] = 1;
        uint256 size = 1;
        for (uint256 j = 0; j < n; j++) {
            uint256 c = point[j];
            for (uint256 k = 0; k < size; k++) {
                uint256 hi = GF128.mul(t[k], c);
                t[size + k] = hi;
                t[k] = GF128.add(t[k], hi); // t[k]·(1 ⊕ c)
            }
            size <<= 1;
        }
    }

    /// teval for one witness segment from its three operand blobs.
    function evalSegment(
        bytes calldata blobA,
        bytes calldata blobB,
        bytes calldata blobC,
        uint256 lambda,
        uint256[] memory rx,
        uint256[] memory ry
    ) internal pure returns (uint256) {
        uint256 a = _acc(blobA, rx, ry);
        uint256 b = _acc(blobB, rx, ry);
        uint256 c = _acc(blobC, rx, ry);
        // evaluate_univariate([a,b,c], λ) — Horner, highest first.
        return GF128.add(a, GF128.mul(lambda, GF128.add(b, GF128.mul(lambda, c))));
    }

    function _acc(bytes calldata blob, uint256[] memory rx, uint256[] memory ry)
        private
        pure
        returns (uint256 acc)
    {
        uint256 n = blob.length / 4;
        for (uint256 i = 0; i < n; i++) {
            uint256 rec;
            assembly ("memory-safe") {
                rec := shr(224, calldataload(add(blob.offset, mul(i, 4))))
            }
            acc = GF128.add(acc, GF128.mul(rx[rec >> 16], ry[rec & 0xffff]));
        }
    }
}
