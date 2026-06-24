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

    /// @notice Field multiplication.
    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        return reduce(clmul(a, b));
    }

    /// @notice Field squaring (`mul(a, a)`; could use bit-spreading for speed).
    function sqr(uint256 a) internal pure returns (uint256) {
        return mul(a, a);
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
