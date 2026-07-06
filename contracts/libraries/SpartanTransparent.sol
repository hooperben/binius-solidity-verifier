// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GF128} from "./GF128.sol";
import {WiringMle} from "./WiringMle.sol";

/// @title SpartanTransparent — the cheap Phase-A transparent evals
/// @notice Ports of the non-wiring transparent closures feeding the combined-ZK-FRI
///         Phase-A assert:
///           • mask:  mlecheck::libra_eval(r_x, query_k, query_j, n_vars, degree)
///             with (query_k, query_j) = point.split_at(m_d) — the Libra mask MLE.
///           • pubcheckEq: eq(pubcheck_point ‖ 0, query) = eq_ind(prefix)·∏(1⊕suffix)
///             (half of the trace transparent; the rs_eq half is TensorAlgebra-based).
library SpartanTransparent {
    /// Σ_{j<nVars} eqJ[j] · Σ_{k≤degree} eqK[k] · r_j^k — the MLE of the Libra mask
    /// evaluation table at (queryK, queryJ). Keccak ZK: nVars=16, degree=2, m_d=2.
    function libraEval(
        uint256[] memory chalPoint,
        uint256[] memory queryK,
        uint256[] memory queryJ,
        uint256 nVars,
        uint256 degree
    ) internal pure returns (uint256 s) {
        uint256[] memory eqJ = WiringMle.eqTensor(queryJ);
        uint256[] memory eqK = WiringMle.eqTensor(queryK);
        for (uint256 j = 0; j < nVars && j < eqJ.length; j++) {
            uint256 r = chalPoint[j];
            uint256 pw = 1;
            uint256 inner = 0;
            for (uint256 k = 0; k <= degree && k < eqK.length; k++) {
                inner = GF128.add(inner, GF128.mul(eqK[k], pw));
                pw = GF128.mul(pw, r);
            }
            s = GF128.add(s, GF128.mul(eqJ[j], inner));
        }
    }

    /// eq(pubcheckPoint ‖ 0, query): eq_ind over the prefix (∏ 1 ⊕ a_i ⊕ x_i in char 2)
    /// times ∏_{i≥k}(1 ⊕ x_i) over the suffix.
    function pubcheckEq(uint256[] memory pubcheckPoint, uint256[] memory query)
        internal
        pure
        returns (uint256 acc)
    {
        uint256 k = pubcheckPoint.length;
        acc = 1;
        for (uint256 i = 0; i < k; i++) {
            acc = GF128.mul(acc, GF128.add(1, GF128.add(pubcheckPoint[i], query[i])));
        }
        for (uint256 i = k; i < query.length; i++) {
            acc = GF128.mul(acc, GF128.add(1, query[i]));
        }
    }
}
