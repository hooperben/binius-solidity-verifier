// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DirectConstraintVerifier} from "./direct/DirectConstraintVerifier.sol";

/// @title PreimageGate — "I know the keccak256 pre-image" gate
/// @notice Stores a public commitment `hash = keccak256(secret)` and exposes
///         `iKnowThePreImage(proof)` which accepts a proof that the caller knows
///         some `x` with `keccak256(x) == hash`.
///
/// @dev    Backed by the DIRECT Binius64 keccak verifier
///         (`DirectConstraintVerifier`): the "proof" is the circuit witness, so
///         this is SOUND (a wrong witness or wrong pre-image is rejected) but NOT
///         zero-knowledge — the witness reveals the pre-image. The hiding/ZK
///         version is a drop-in replacement once `BiniusVerifier.verify`
///         (succinct + ZK) is sound (see PORT_PROGRESS.md).
contract PreimageGate {
    /// Public commitment: keccak256(secret).
    bytes32 public immutable hash;
    /// Value-vector index of the 4 little-endian digest words (circuit-specific).
    uint256 public immutable digestOffset;

    constructor(bytes32 _hash, uint256 _digestOffset) {
        hash = _hash;
        digestOffset = _digestOffset;
    }

    /// @notice Accept a proof that the caller knows a pre-image of `hash`.
    /// @param vv        the keccak circuit value vector (the witness / "proof")
    /// @param constants the circuit constants (checked against vv prefix)
    /// @param data      the packed constraint blob
    /// @return true iff the witness satisfies the keccak circuit AND the digest it
    ///         commits to equals `hash`. Reverts otherwise.
    function iKnowThePreImage(
        uint64[] calldata vv,
        uint64[] calldata constants,
        bytes calldata data
    ) external view returns (bool) {
        require(DirectConstraintVerifier.verify(vv, constants, data), "invalid proof");
        require(_digest(vv) == hash, "wrong pre-image");
        return true;
    }

    /// Reconstruct the 32-byte digest from the 4 little-endian 64-bit words at
    /// `digestOffset` in the value vector.
    function _digest(uint64[] calldata vv) internal view returns (bytes32 d) {
        bytes memory out = new bytes(32);
        for (uint256 i = 0; i < 4; i++) {
            uint64 w = vv[digestOffset + i];
            for (uint256 b = 0; b < 8; b++) {
                out[i * 8 + b] = bytes1(uint8(w >> (8 * b)));
            }
        }
        assembly ("memory-safe") {
            d := mload(add(out, 32))
        }
    }
}
