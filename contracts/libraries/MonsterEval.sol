// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GF128} from "./GF128.sol";
import {WiringMle} from "./WiringMle.sol";
import {Multilinear} from "./Multilinear.sol";

/// @title MonsterEval — the shift-reduction "monster multilinear" evaluation
/// @notice Port of upstream `shift::check_eval`'s public computation (the single alive
///         derived wire it materializes): the MLE of the inner circuit's shifted-operand
///         wiring at public challenge points.
///           monster = Σ_op hOp[op] · MLE_{r_s}( grid[op] )
///           grid[op][amount] = Σ_mi λ^{mi+1} Σ_{refs(mi,op,amount)} rxpT[ci]·ryT[vi]
///         For the keccak preimage circuit the IntMul side is empty, so the monster is
///         the BitAnd part alone (3 operands over the AND constraints).
///         hOp = `evaluate_h_op`: shift-indicator inner products with l̃ (the 64-pt
///         Lagrange evals at the shared univariate challenge r_ẑ').
/// @dev    Ref blob format (test/vectors/wiring/shift_and_{mi}.bin): 6-byte records
///         `shiftId u8 | amount u8 | ci u16 BE | vi u16 BE`. All formulas are
///         char-2 (− ≡ + ≡ XOR); ports of shift_ind.rs + monster.rs.
library MonsterEval {
    // --- shift indicator builders (shift_ind.rs) ---

    /// (σ, σ′) partial evals over all i for fixed (r_j, r_s); length 2^n each.
    function sigmas(uint256[] memory rJ, uint256[] memory rS)
        internal
        pure
        returns (uint256[] memory sigma, uint256[] memory sigmaPrime)
    {
        uint256 n = rJ.length;
        sigma = new uint256[](1 << n);
        sigmaPrime = new uint256[](1 << n);
        sigma[0] = 1;
        for (uint256 k = 0; k < n; k++) {
            uint256 jk = rJ[k];
            uint256 sk = rS[k];
            uint256 both = GF128.mul(jk, sk);
            uint256 jOneS = jk ^ both; // j·(1−s)
            uint256 oneJS = sk ^ both; // (1−j)·s
            uint256 xorJS = jk ^ sk;
            uint256 eqJS = 1 ^ xorJS;
            for (uint256 i = 0; i < (uint256(1) << k); i++) {
                uint256 si = sigma[i];
                uint256 spi = sigmaPrime[i];
                sigma[(uint256(1) << k) | i] = GF128.mul(jOneS, si);
                sigmaPrime[(uint256(1) << k) | i] = GF128.mul(oneJS, si) ^ GF128.mul(eqJS, spi);
                sigma[i] = GF128.mul(eqJS, si) ^ GF128.mul(jOneS, spi);
                sigmaPrime[i] = GF128.mul(spi, oneJS);
            }
        }
    }

    /// φ partial evals over all i for fixed r_s; length 2^n.
    function phi(uint256[] memory rS) internal pure returns (uint256[] memory p) {
        uint256 n = rS.length;
        p = new uint256[](1 << n);
        for (uint256 k = 0; k < n; k++) {
            uint256 sk = rS[k];
            for (uint256 i = 0; i < (uint256(1) << k); i++) {
                uint256 hi = sk ^ GF128.mul(1 ^ sk, p[i]);
                p[(uint256(1) << k) | i] = hi;
                p[i] = p[i] ^ (hi ^ sk);
            }
        }
    }

    /// σ with i and j swapped (SLL indicator); length 2^n.
    function sigmasTranspose(uint256[] memory rJ, uint256[] memory rS)
        internal
        pure
        returns (uint256[] memory st)
    {
        uint256 n = rJ.length;
        st = new uint256[](1 << n);
        uint256[] memory stp = new uint256[](1 << n);
        st[0] = 1;
        for (uint256 k = 0; k < n; k++) {
            uint256 both = GF128.mul(rJ[k], rS[k]);
            uint256 xorJS = rJ[k] ^ rS[k];
            uint256 eqJS = 1 ^ xorJS;
            uint256 zero = eqJS ^ both;
            for (uint256 i = 0; i < (uint256(1) << k); i++) {
                uint256 si = st[i];
                uint256 spi = stp[i];
                st[(uint256(1) << k) | i] = GF128.mul(xorJS, si) ^ GF128.mul(zero, spi);
                stp[(uint256(1) << k) | i] = GF128.mul(both, spi);
                stp[i] = GF128.mul(both, si) ^ GF128.mul(xorJS, spi);
                st[i] = GF128.mul(zero, si);
            }
        }
    }

    // --- evaluate_h_op (monster.rs) ---

    /// The 8 shift-selector evaluations [sll, srl, sra, rotr, sll32, srl32, sra32, rotr32].
    function hOp(uint256[] memory lTilde, uint256[] memory rJ, uint256[] memory rS)
        internal
        pure
        returns (uint256[8] memory h)
    {
        require(lTilde.length == 64 && rJ.length == 6 && rS.length == 6, "hOp dims");
        (uint256[] memory sig, uint256[] memory sigP) = sigmas(rJ, rS);
        uint256[] memory sigT = sigmasTranspose(rJ, rS);
        uint256[] memory ph = phi(rS);
        uint256 jProd = 1;
        for (uint256 i = 0; i < 6; i++) jProd = GF128.mul(jProd, rJ[i]);

        h[0] = _ip(lTilde, sigT, 0, 64); // sll
        h[1] = _ip(lTilde, sig, 0, 64); // srl
        h[2] = h[1] ^ GF128.mul(jProd, _ip(lTilde, ph, 0, 64)); // sra
        {
            uint256 acc;
            for (uint256 i = 0; i < 64; i++) {
                acc = acc ^ GF128.mul(lTilde[i], sig[i] ^ sigP[i]);
            }
            h[3] = acc; // rotr
        }

        // 32-bit variants over the low 5 coordinates.
        uint256[] memory rJ5 = _head(rJ, 5);
        uint256[] memory rS5 = _head(rS, 5);
        (uint256[] memory sig32, uint256[] memory sig32P) = sigmas(rJ5, rS5);
        uint256[] memory sig32T = sigmasTranspose(rJ5, rS5);
        uint256[] memory ph32 = phi(rS5);
        uint256 jProd32 = 1;
        for (uint256 i = 0; i < 5; i++) jProd32 = GF128.mul(jProd32, rJ[i]);
        // eq tensor of r_j[5..6] = [1 ⊕ r_j5, r_j5]
        uint256 t0 = 1 ^ rJ[5];
        uint256 t1 = rJ[5];

        h[4] = GF128.mul(t0, _ip(lTilde, sig32T, 0, 32)) ^ GF128.mul(t1, _ip(lTilde, sig32T, 32, 32));
        h[5] = GF128.mul(t0, _ip(lTilde, sig32, 0, 32)) ^ GF128.mul(t1, _ip(lTilde, sig32, 32, 32));
        h[6] = h[5]
            ^ GF128.mul(t0, GF128.mul(jProd32, _ip(lTilde, ph32, 0, 32)))
            ^ GF128.mul(t1, GF128.mul(jProd32, _ip(lTilde, ph32, 32, 32)));
        {
            uint256 a0;
            uint256 a1;
            for (uint256 i = 0; i < 32; i++) {
                uint256 rot = sig32[i] ^ sig32P[i];
                a0 = a0 ^ GF128.mul(lTilde[i], rot);
                a1 = a1 ^ GF128.mul(lTilde[32 + i], rot);
            }
            h[7] = GF128.mul(t0, a0) ^ GF128.mul(t1, a1); // rotr32
        }
    }

    // --- the monster itself (BitAnd part; IntMul side empty for this circuit) ---

    /// `blobs` = shift_and_0 | shift_and_1 | shift_and_2 concatenated; `off` = 4
    /// boundary offsets. λ powers: operand mi scaled by λ^(mi+1).
    function monster(
        bytes calldata blobs,
        uint256[4] calldata off,
        uint256 lambda,
        uint256[] memory rxpT,
        uint256[] memory ryT,
        uint256[] memory rS,
        uint256[8] memory h
    ) internal pure returns (uint256 result) {
        uint256[] memory grid = new uint256[](8 * 64);
        uint256 coeff = lambda;
        for (uint256 mi = 0; mi < 3; mi++) {
            uint256[] memory sub = new uint256[](8 * 64);
            bytes calldata blob = blobs[off[mi]:off[mi + 1]];
            uint256 nRefs = blob.length / 6;
            for (uint256 r = 0; r < nRefs; r++) {
                uint256 rec;
                assembly ("memory-safe") {
                    rec := shr(208, calldataload(add(blob.offset, mul(r, 6))))
                }
                // rec = shiftId(8) | amount(8) | ci(16) | vi(16)
                uint256 slot = ((rec >> 40) << 6) | ((rec >> 32) & 0x3f);
                sub[slot] = sub[slot]
                    ^ GF128.mul(rxpT[(rec >> 16) & 0xffff], ryT[rec & 0xffff]);
            }
            for (uint256 s = 0; s < 512; s++) {
                if (sub[s] != 0) grid[s] = grid[s] ^ GF128.mul(coeff, sub[s]);
            }
            coeff = GF128.mul(coeff, lambda);
        }
        // Per shift id: fold the 64-wide row at r_s, then combine with hOp.
        for (uint256 sid = 0; sid < 8; sid++) {
            uint256[] memory row = new uint256[](64);
            bool nonzero;
            for (uint256 a = 0; a < 64; a++) {
                row[a] = grid[(sid << 6) | a];
                if (row[a] != 0) nonzero = true;
            }
            if (!nonzero) continue;
            result = result ^ GF128.mul(h[sid], Multilinear.eval(row, rS));
        }
    }

    function _ip(uint256[] memory a, uint256[] memory b, uint256 aOff, uint256 n)
        private
        pure
        returns (uint256 acc)
    {
        for (uint256 i = 0; i < n; i++) {
            acc = acc ^ GF128.mul(a[aOff + i], b[i]);
        }
    }

    function _head(uint256[] memory a, uint256 n) private pure returns (uint256[] memory out) {
        out = new uint256[](n);
        for (uint256 i = 0; i < n; i++) out[i] = a[i];
    }
}
