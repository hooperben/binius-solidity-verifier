// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GF128} from "./GF128.sol";

/// @title Lagrange — barycentric Lagrange basis evaluation over an additive subspace
/// @notice Port of upstream `lagrange_evals_scalars`: for an additive (binary) subspace
///         domain all barycentric weights coincide, so
///           w = (∏_{j≥1} dom[j])⁻¹;  L_i(z) = prefix_i · suffix_i · w
///         with prefix_i = ∏_{j<i}(z ⊕ dom[j]), suffix_i = ∏_{j>i}(z ⊕ dom[j]).
library Lagrange {
    function evals(uint256[] memory dom, uint256 z)
        internal
        pure
        returns (uint256[] memory l)
    {
        uint256 n = dom.length;
        uint256 prod = 1;
        for (uint256 j = 1; j < n; j++) {
            prod = GF128.mul(prod, dom[j]);
        }
        uint256 w = GF128.inv(prod);
        uint256[] memory pre = new uint256[](n);
        pre[0] = 1;
        for (uint256 i = 1; i < n; i++) {
            pre[i] = GF128.mul(pre[i - 1], z ^ dom[i - 1]);
        }
        uint256[] memory suf = new uint256[](n);
        suf[n - 1] = 1;
        for (uint256 i = n - 1; i > 0; i--) {
            suf[i - 1] = GF128.mul(suf[i], z ^ dom[i]);
        }
        l = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            l[i] = GF128.mul(GF128.mul(pre[i], suf[i]), w);
        }
    }
}
