// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GF128} from "./GF128.sol";

/// @title RsEq — ring-switching eq indicator (DP24) over the tensor algebra B128⊗_{B1}B128
/// @notice Port of upstream `ring_switch::eval_rs_eq`:
///           acc = 1 (vertical); for each (v_i, h_i) in zip(zVals, query):
///             acc = acc + scale_vertical(acc, v_i) + scale_horizontal(acc, h_i)
///           return fold_vertical(acc, rowBatch)
///         A tensor element is 128 B128 coefficients (row i = vertical coefficient of
///         horizontal basis bit i). scale_vertical = component-wise mul;
///         scale_horizontal = bit-transpose → scale_vertical → bit-transpose;
///         fold_vertical = inner product of the TRANSPOSED element with rowBatch
///         (rowBatch = eq tensor of the 7 ring-switch r_double_prime challenges, 128 elems).
library RsEq {
    function evalRsEq(
        uint256[] memory zVals,
        uint256[] memory query,
        uint256[] memory rowBatch
    ) internal pure returns (uint256) {
        require(zVals.length == query.length, "rs_eq length");
        require(rowBatch.length == 128, "rowBatch length");
        uint256[128] memory acc;
        acc[0] = 1; // from_vertical(1)
        for (uint256 i = 0; i < zVals.length; i++) {
            uint256[128] memory vert;
            for (uint256 k = 0; k < 128; k++) vert[k] = GF128.mul(acc[k], zVals[i]);
            uint256[128] memory hztl = _transpose(acc);
            for (uint256 k = 0; k < 128; k++) hztl[k] = GF128.mul(hztl[k], query[i]);
            hztl = _transpose(hztl);
            for (uint256 k = 0; k < 128; k++) acc[k] = acc[k] ^ vert[k] ^ hztl[k];
        }
        uint256[128] memory t = _transpose(acc);
        uint256 fold;
        for (uint256 k = 0; k < 128; k++) fold = GF128.add(fold, GF128.mul(t[k], rowBatch[k]));
        return fold;
    }

    /// 128×128 bit-matrix transpose: out[j] bit i = in[i] bit j.
    function _transpose(uint256[128] memory a) private pure returns (uint256[128] memory out) {
        for (uint256 i = 0; i < 128; i++) {
            uint256 row = a[i];
            uint256 j = 0;
            while (row != 0) {
                if (row & 1 == 1) out[j] |= (1 << i);
                row >>= 1;
                j++;
            }
        }
    }
}
