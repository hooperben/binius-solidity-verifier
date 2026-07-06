// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title GF128 — GF(2^128) arithmetic for the Binius GHASH field
/// @notice Field used by Binius64's `BinaryField128bGhash`: GF(2^128) with the
///         GHASH reduction polynomial `X^128 + X^7 + X^2 + X + 1`.
///
///         An element is a `uint256` whose low 128 bits hold the polynomial
///         coefficients, bit `i` = coefficient of `X^i`. Addition is XOR.
///
/// @dev    IMPORTANT — conformance: Binius uses the BearSSL GHASH element
///         representation (see `crates/field/src/arch/portable/arithmetic/ghash.rs`,
///         which notes it "does not conform to the bit-endianness of the GCM
///         spec"). The polynomial reduction below is correct for the natural
///         "bit i = coeff of X^i" encoding; before trusting it you MUST run
///         conformance vectors generated from `BinaryField128bGhash::mul`
///         (see VERIFIER_PLAN.md §7). The implementations here are
///         correct-by-construction but unoptimized (bit-serial); a production
///         verifier needs a limb-based carryless multiply.
library GF128 {
    uint256 internal constant MASK128 = (1 << 128) - 1;
    // Reduction polynomial X^128 + X^7 + X^2 + X + 1, as the 129-bit value
    // (1 << 128) | 0b10000111.
    uint256 private constant POLY = (uint256(1) << 128) | 0x87;

    /// @notice Field addition (XOR).
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        return (a ^ b) & MASK128;
    }

    /// @notice Carryless (polynomial) product of two 128-bit elements into a
    ///         256-bit polynomial, no reduction. Bit-serial; O(128).
    function clmul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        a &= MASK128;
        b &= MASK128;
        for (uint256 i = 0; i < 128; i++) {
            if ((b >> i) & 1 == 1) {
                r ^= a << i;
            }
        }
    }

    /// @notice Reduce a <=256-bit polynomial modulo the GHASH polynomial,
    ///         returning a 128-bit field element. Bit-serial; O(128).
    function reduce(uint256 p) internal pure returns (uint256) {
        for (uint256 i = 255; i >= 128; i--) {
            if ((p >> i) & 1 == 1) {
                // X^i term: XOR in POLY shifted so its top term cancels bit i.
                p ^= POLY << (i - 128);
            }
            if (i == 128) break; // avoid uint underflow on the loop counter
        }
        return p & MASK128;
    }

    /// @notice Field multiplication — 4-bit-windowed carryless multiply + GHASH fold.
    /// @dev ~10× cheaper than the bit-serial reference (`reduce(clmul(a,b))`), which is
    ///      kept below for conformance cross-checks. Scratch table T[j] = a·j (carryless,
    ///      j < 16) lives past the free-memory pointer for the duration of the block.
    ///      Product accumulates top-nibble-first (r ≤ 255 bits, never overflows); the
    ///      256→128 reduction folds hi·(x^7+x^2+x+1) twice (second fold ≤ 13 bits).
    function mul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let M := 0xffffffffffffffffffffffffffffffff
            a := and(a, M)
            b := and(b, M)
            let fmp := mload(0x40)
            // T[0..15]: carryless multiples of a.
            mstore(fmp, 0)
            mstore(add(fmp, 0x20), a)
            let t2 := shl(1, a)
            mstore(add(fmp, 0x40), t2)
            mstore(add(fmp, 0x60), xor(t2, a))
            let t4 := shl(2, a)
            mstore(add(fmp, 0x80), t4)
            mstore(add(fmp, 0xa0), xor(t4, a))
            mstore(add(fmp, 0xc0), xor(t4, t2))
            mstore(add(fmp, 0xe0), xor(t4, xor(t2, a)))
            let t8 := shl(3, a)
            mstore(add(fmp, 0x100), t8)
            mstore(add(fmp, 0x120), xor(t8, a))
            mstore(add(fmp, 0x140), xor(t8, t2))
            mstore(add(fmp, 0x160), xor(t8, xor(t2, a)))
            mstore(add(fmp, 0x180), xor(t8, t4))
            mstore(add(fmp, 0x1a0), xor(t8, xor(t4, a)))
            mstore(add(fmp, 0x1c0), xor(t8, xor(t4, t2)))
            mstore(add(fmp, 0x1e0), xor(t8, xor(t4, xor(t2, a))))
            // Schoolbook over b's nibbles, top-down: r = Σ T[nib_j] << 4j.
            let acc := 0
            for { let sh := 124 } true {} {
                acc := xor(shl(4, acc), mload(add(fmp, shl(5, and(shr(sh, b), 0xf)))))
                if iszero(sh) { break }
                sh := sub(sh, 4)
            }
            // Reduce mod x^128 + x^7 + x^2 + x + 1.
            let hi := shr(128, acc)
            let lo := and(acc, M)
            let f := xor(xor(hi, shl(1, hi)), xor(shl(2, hi), shl(7, hi)))
            let f2 := shr(128, f)
            r := xor(xor(lo, and(f, M)), xor(xor(f2, shl(1, f2)), xor(shl(2, f2), shl(7, f2))))
        }
    }

    /// @notice Reference field multiplication (bit-serial) — kept for conformance
    ///         cross-checks against the optimized `mul`.
    function mulRef(uint256 a, uint256 b) internal pure returns (uint256) {
        return reduce(clmul(a, b));
    }

    /// @notice Field squaring (`mul(a, a)`; could use bit-spreading for speed).
    function sqr(uint256 a) internal pure returns (uint256) {
        return mul(a, a);
    }

    /// @notice Line extrapolation: the line through (0,x0) and (1,x1) at `z`.
    ///         `x0 + (x1 - x0)·z`; in GF(2^k) subtraction is XOR (`add`).
    ///         (upstream math::line::extrapolate_line)
    function extrapolateLine(uint256 x0, uint256 x1, uint256 z) internal pure returns (uint256) {
        return add(x0, mul(add(x1, x0), z));
    }

    /// @notice One inverse-additive-NTT butterfly + line extrapolation at challenge `r`,
    ///         the FRI fold of a pair (upstream fri::fold::fold_pair). `t` is the NTT
    ///         twiddle for this (round, index). Returns the folded value.
    ///         v' = v + u; u' = u + v'·t; result = extrapolateLine(u', v', r).
    function foldPair(uint256 u, uint256 v, uint256 t, uint256 r) internal pure returns (uint256) {
        uint256 v2 = add(v, u);
        uint256 u2 = add(u, mul(v2, t));
        return extrapolateLine(u2, v2, r);
    }

    /// @notice Multiplicative inverse via Fermat: `a^(2^128 - 2)`.
    /// @dev Reverts on zero. ~254 field multiplications.
    function inv(uint256 a) internal pure returns (uint256) {
        a &= MASK128;
        require(a != 0, "GF128: inverse of zero");
        // a^(2^128 - 2) = a^(2 + 2^2 + ... + 2^127) = product of a^(2^i) for i in 1..127.
        uint256 result = 1;
        uint256 acc = a; // a^(2^0)
        for (uint256 i = 0; i < 127; i++) {
            acc = sqr(acc); // a^(2^(i+1))
            result = mul(result, acc);
        }
        return result;
    }
}
