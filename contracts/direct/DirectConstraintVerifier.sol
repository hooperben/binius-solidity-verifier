// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Word} from "../libraries/Word.sol";

/// @title DirectConstraintVerifier — non-succinct Binius64 witness checker
/// @notice Solidity port of `binius_core::verify::verify_constraints`
///         (`third_party/binius64/crates/core/src/verify.rs`): given the full
///         committed value vector, it checks every AND and MUL constraint holds
///         and that the constants section matches.
///
///         This is the DIRECT checker, not the succinct BaseFold/FRI verifier:
///         the "proof" is the entire witness, so it is large and NOT
///         zero-knowledge. It exists to demonstrate an end-to-end keccak256
///         pre-image check on the EVM against binius's real constraint system
///         (see VERIFIER_PLAN.md for the succinct path).
///
/// @dev Constraint blob wire format (this repo's packing; all big-endian):
///        nAnd : uint32
///        nMul : uint32
///        nAnd × AndConstraint{ a, b, c }
///        nMul × MulConstraint{ a, b, hi, lo }
///      where each Operand = uint16 termCount, then termCount × Term, and
///        Term = uint32 valueIndex || uint8 shiftVariant || uint8 amount  (6 bytes)
///      An operand evaluates to the XOR of `Word.shift(vv[idx], variant, amount)`
///      over its terms (empty operand = 0).
library DirectConstraintVerifier {
    /// @param vv        the full committed value vector (u64 words)
    /// @param constants expected constants; checked against vv[0..constants.length]
    /// @param data      the packed constraint blob
    /// @return ok       true iff constants match and all constraints are satisfied
    function verify(uint64[] calldata vv, uint64[] calldata constants, bytes calldata data)
        internal
        pure
        returns (bool ok)
    {
        // Constants occupy the start of the value vector.
        for (uint256 i = 0; i < constants.length; i++) {
            if (vv[i] != constants[i]) return false;
        }

        uint256 o = 0;
        uint32 nAnd = uint32(bytes4(data[o:o + 4]));
        o += 4;
        uint32 nMul = uint32(bytes4(data[o:o + 4]));
        o += 4;

        for (uint256 k = 0; k < nAnd; k++) {
            uint64 a;
            uint64 b;
            uint64 c;
            (a, o) = _evalOperand(vv, data, o);
            (b, o) = _evalOperand(vv, data, o);
            (c, o) = _evalOperand(vv, data, o);
            // (A & B) ^ C == 0
            if (((a & b) ^ c) != 0) return false;
        }

        for (uint256 k = 0; k < nMul; k++) {
            uint64 a;
            uint64 b;
            uint64 hi;
            uint64 lo;
            (a, o) = _evalOperand(vv, data, o);
            (b, o) = _evalOperand(vv, data, o);
            (hi, o) = _evalOperand(vv, data, o);
            (lo, o) = _evalOperand(vv, data, o);
            // A * B == (HI << 64) | LO  (full 128-bit product)
            uint256 product = uint256(a) * uint256(b);
            if (product != ((uint256(hi) << 64) | uint256(lo))) return false;
        }

        return true;
    }

    /// Evaluate one operand starting at `o`; returns its value and the new cursor.
    function _evalOperand(uint64[] calldata vv, bytes calldata data, uint256 o)
        private
        pure
        returns (uint64 acc, uint256)
    {
        uint16 cnt = uint16(bytes2(data[o:o + 2]));
        o += 2;
        for (uint256 i = 0; i < cnt; i++) {
            uint32 idx = uint32(bytes4(data[o:o + 4]));
            uint8 variant = uint8(data[o + 4]);
            uint8 amount = uint8(data[o + 5]);
            o += 6;
            acc ^= Word.shift(vv[idx], variant, amount);
        }
        return (acc, o);
    }
}
