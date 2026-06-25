// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Word — Binius64 64-bit word shift/rotate semantics
/// @notice Faithful Solidity port of `binius_core::word::Word`'s shift/rotate
///         operations (`third_party/binius64/crates/core/src/word.rs`). A
///         `Word` is a `u64`; here it is a `uint64`.
///
///         `ShiftVariant` integer encoding (the byte used in the proof wire
///         format and in the Rust `SerializeBytes` impl):
///           0 Sll    logical left
///           1 Slr    logical right
///           2 Sar    arithmetic right (64-bit, sign = bit 63)
///           3 Rotr   rotate right (64-bit)
///           4 Sll32  logical left,  independent 32-bit lanes
///           5 Srl32  logical right, independent 32-bit lanes
///           6 Sra32  arithmetic right, 32-bit lanes (sign = bit 31 of lane)
///           7 Rotr32 rotate right, 32-bit lanes
///
/// @dev    The 64-bit `<<`/`>>`/`sar` are only defined upstream for amount < 64
///         (proptests never exercise >= 64). `rotr` reduces mod 64; the four
///         `*32` ops mask the amount with `& 0x1F`. All edge cases match word.rs.
library Word {
    function shift(uint64 w, uint8 variant, uint8 amount) internal pure returns (uint64) {
        if (variant == 0) return sll(w, amount);
        if (variant == 1) return slr(w, amount);
        if (variant == 2) return sar(w, amount);
        if (variant == 3) return rotr(w, amount);
        if (variant == 4) return sll32(w, amount);
        if (variant == 5) return srl32(w, amount);
        if (variant == 6) return sra32(w, amount);
        if (variant == 7) return rotr32(w, amount);
        revert("Word: bad shift variant");
    }

    // --- 64-bit ops ---

    function sll(uint64 x, uint8 n) internal pure returns (uint64) {
        return x << n; // uint64 truncates past bit 63
    }

    function slr(uint64 x, uint8 n) internal pure returns (uint64) {
        return x >> n;
    }

    /// Arithmetic shift right over the full 64-bit value (sign bit = bit 63).
    function sar(uint64 x, uint8 n) internal pure returns (uint64) {
        if (n == 0) return x;
        uint64 r = x >> n;
        if (x >> 63 == 1) {
            // Set the top n bits.
            r |= ~(type(uint64).max >> n);
        }
        return r;
    }

    /// Rotate right within 64 bits; amount reduced mod 64.
    function rotr(uint64 x, uint8 n) internal pure returns (uint64) {
        uint256 r = uint256(n) & 63;
        if (r == 0) return x;
        return (x >> uint8(r)) | (x << uint8(64 - r));
    }

    // --- 32-bit lane ops (amount masked with & 0x1F) ---

    function sll32(uint64 x, uint8 n) internal pure returns (uint64) {
        uint8 s = n & 0x1f;
        uint32 lo = uint32(x) << s;
        uint32 hi = uint32(x >> 32) << s;
        return (uint64(hi) << 32) | uint64(lo);
    }

    function srl32(uint64 x, uint8 n) internal pure returns (uint64) {
        uint8 s = n & 0x1f;
        uint32 lo = uint32(x) >> s;
        uint32 hi = uint32(x >> 32) >> s;
        return (uint64(hi) << 32) | uint64(lo);
    }

    function sra32(uint64 x, uint8 n) internal pure returns (uint64) {
        uint8 s = n & 0x1f;
        uint32 lo = uint32(int32(uint32(x)) >> s);
        uint32 hi = uint32(int32(uint32(x >> 32)) >> s);
        return (uint64(hi) << 32) | uint64(lo);
    }

    function rotr32(uint64 x, uint8 n) internal pure returns (uint64) {
        uint8 s = n & 0x1f;
        return (uint64(_rotr32lane(uint32(x >> 32), s)) << 32)
            | uint64(_rotr32lane(uint32(x), s));
    }

    function _rotr32lane(uint32 lane, uint8 s) private pure returns (uint32) {
        if (s == 0) return lane;
        return (lane >> s) | (lane << (32 - s));
    }
}
