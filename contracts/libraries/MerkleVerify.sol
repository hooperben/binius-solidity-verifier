// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SHA256} from "./SHA256.sol";

/// @title MerkleVerify — Binius SHA-256 Merkle path verification
/// @notice Matches Binius64's `Sha256HashSuite` (`crates/hash/src/sha256.rs`):
///
///         * **Leaf hash** = full SHA-256 of the serialized leaf  -> EVM `sha256`
///           precompile (`0x02`) works directly.
///         * **Inner node** = a *single raw SHA-256 block compression* over the
///           64-byte block `left || right`, starting from the CUSTOM initial
///           state `sha256("BINIUS SHA-256 COMPRESS")`, with NO length padding
///           (`Sha256Compression`).
///
/// @dev    The inner-node compression is NOT `sha256(left||right)`: the EVM
///         precompile pads and starts from the standard IV, so it CANNOT be used
///         for inner nodes. The SHA-256 block-compression core (64-round) is
///         provided by `SHA256.compress`, seeded with `CUSTOM_IV` — Phase A
///         complete. The core is self-validated against the `sha256` precompile
///         in the tests.
///
///         Conformance-pending: the byte-exact match of this inner-node hash to
///         binius's `Sha256Compression` (IV→state mapping, left/right ordering)
///         must still be checked against the Rust reference with generated
///         vectors (VERIFIER_PLAN.md §7).
library MerkleVerify {
    using SHA256 for bytes32;

    /// `sha256("BINIUS SHA-256 COMPRESS")` — the custom compression IV.
    bytes32 internal constant CUSTOM_IV =
        0xf54f6816d217a753c854411d561b4f574e527ea341fd2df132f903638c015437;

    /// @notice Hash a leaf's serialized bytes (full SHA-256, via precompile).
    function hashLeaf(bytes memory leaf) internal pure returns (bytes32) {
        return sha256(leaf);
    }

    /// @notice Verify that `leafHash` sits at `index` under `root`, given the
    ///         sibling hashes from leaf to root.
    /// @param leafHash   the (already-computed) leaf hash
    /// @param index      leaf index within the tree layer
    /// @param siblings   sibling node hashes, bottom-up
    /// @param root       expected Merkle root
    function verifyPath(
        bytes32 leafHash,
        uint256 index,
        bytes32[] memory siblings,
        bytes32 root
    ) internal pure returns (bool) {
        bytes32 node = leafHash;
        uint256 idx = index;
        for (uint256 i = 0; i < siblings.length; i++) {
            bytes32 sib = siblings[i];
            if (idx & 1 == 0) {
                node = hashInner(node, sib);
            } else {
                node = hashInner(sib, node);
            }
            idx >>= 1;
        }
        return node == root;
    }

    /// `CUSTOM_IV` as the SHA-256 chaining state, with each 32-bit word
    /// byte-reversed. Binius's `Sha256Compression` loads the IV via `must_cast`
    /// ([u8;32]→[u32;8], native little-endian) and writes the output back the same
    /// way, whereas our `SHA256.compress` uses standard big-endian word order. So
    /// for the inner-node compression we feed the per-word-byte-swapped IV and
    /// swap the output words back. (The message block left||right is big-endian in
    /// both — standard `compress256` — so it needs no swap.)
    bytes32 private constant CUSTOM_IV_STATE =
        0x16684ff553a717d21d4154c8574f1b56a37e524ef12dfd416303f9323754018c;

    /// @notice 2-to-1 inner-node compression: a single custom-IV SHA-256 block
    ///         compression over `left || right`, no length padding
    ///         (`Sha256Compression`), byte-exact with the upstream little-endian
    ///         word mapping.
    function hashInner(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return _swapWords(SHA256.compress(CUSTOM_IV_STATE, left, right));
    }

    /// Reverse the bytes within each of the eight 32-bit words of `x`.
    function _swapWords(bytes32 x) private pure returns (bytes32) {
        uint256 v = uint256(x);
        uint256 out = 0;
        for (uint256 i = 0; i < 8; i++) {
            uint256 shift = 224 - 32 * i;
            uint32 w = uint32(v >> shift);
            uint32 s = ((w & 0xff) << 24) | ((w & 0xff00) << 8) | ((w & 0xff0000) >> 8)
                | ((w >> 24) & 0xff);
            out |= uint256(s) << shift;
        }
        return bytes32(out);
    }

    /// @notice Fold a full bottom-up layer of `nodes` (power-of-two length) into
    ///         the Merkle root by repeated 2-to-1 `hashInner` compression — the
    ///         `fold_digests_vector_inplace` operation. Mutates `nodes`.
    function computeRoot(bytes32[] memory nodes) internal pure returns (bytes32) {
        uint256 n = nodes.length;
        require(n > 0 && (n & (n - 1)) == 0, "MerkleVerify: layer not power of two");
        while (n > 1) {
            uint256 half = n >> 1;
            for (uint256 i = 0; i < half; i++) {
                nodes[i] = hashInner(nodes[2 * i], nodes[2 * i + 1]);
            }
            n = half;
        }
        return nodes[0];
    }
}
