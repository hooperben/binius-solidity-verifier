// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SHA256 — raw SHA-256 block compression (64-round core)
/// @notice The SHA-256 compression function `compress256(state, block)`: takes an
///         8-word (256-bit) chaining state and one 512-bit (64-byte) message
///         block, runs the 64-round core, and feeds the result forward
///         (`state + working_vars`). This is the building block the EVM `sha256`
///         precompile does NOT expose — the precompile only does the full padded
///         hash from the standard IV.
///
///         Binius64's Merkle inner nodes (`Sha256Compression`) are exactly this
///         function applied to `left || right` from a custom IV with no length
///         padding, which is why a hand-rolled core is required (see
///         `MerkleVerify.sol` / VERIFIER_PLAN.md Phase A).
///
/// @dev    State word order is big-endian: word 0 occupies the most-significant
///         32 bits of the `bytes32`. This matches the standard SHA-256 digest
///         byte layout, so `compress(STD_IV, paddedBlock)` reproduces the EVM
///         `sha256` precompile for any single-block (≤55-byte) message — the
///         self-contained conformance test for this core.
library SHA256 {
    /// Standard SHA-256 initial hash value H(0).
    bytes32 internal constant STD_IV =
        0x6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19;

    /// @notice Compress one 64-byte block (`w0 || w1`) into `stateIn`.
    /// @param stateIn the 256-bit chaining state (8 big-endian 32-bit words)
    /// @param w0      first 32 bytes of the message block
    /// @param w1      second 32 bytes of the message block
    /// @return the updated 256-bit state (feed-forward added)
    function compress(bytes32 stateIn, bytes32 w0, bytes32 w1)
        internal
        pure
        returns (bytes32)
    {
        unchecked {
            uint32[64] memory k = _k();

            // Chaining state words a..h (big-endian: a is the top 32 bits).
            uint256 s = uint256(stateIn);
            uint32 a = uint32(s >> 224);
            uint32 b = uint32(s >> 192);
            uint32 c = uint32(s >> 160);
            uint32 d = uint32(s >> 128);
            uint32 e = uint32(s >> 96);
            uint32 f = uint32(s >> 64);
            uint32 g = uint32(s >> 32);
            uint32 h = uint32(s);

            // Message schedule W[0..63].
            uint32[64] memory w;
            uint256 b0 = uint256(w0);
            uint256 b1 = uint256(w1);
            for (uint256 i = 0; i < 8; i++) {
                w[i] = uint32(b0 >> (224 - 32 * i));
                w[8 + i] = uint32(b1 >> (224 - 32 * i));
            }
            for (uint256 i = 16; i < 64; i++) {
                uint32 s0 =
                    _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint32 s1 =
                    _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            // Working variables.
            uint32 va = a;
            uint32 vb = b;
            uint32 vc = c;
            uint32 vd = d;
            uint32 ve = e;
            uint32 vf = f;
            uint32 vg = g;
            uint32 vh = h;

            for (uint256 i = 0; i < 64; i++) {
                uint32 bigS1 = _rotr(ve, 6) ^ _rotr(ve, 11) ^ _rotr(ve, 25);
                uint32 ch = (ve & vf) ^ (~ve & vg);
                uint32 t1 = vh + bigS1 + ch + k[i] + w[i];
                uint32 bigS0 = _rotr(va, 2) ^ _rotr(va, 13) ^ _rotr(va, 22);
                uint32 maj = (va & vb) ^ (va & vc) ^ (vb & vc);
                uint32 t2 = bigS0 + maj;
                vh = vg;
                vg = vf;
                vf = ve;
                ve = vd + t1;
                vd = vc;
                vc = vb;
                vb = va;
                va = t1 + t2;
            }

            // Feed-forward: add the working vars back into the chaining state.
            return bytes32(
                (uint256(a + va) << 224) | (uint256(b + vb) << 192)
                    | (uint256(c + vc) << 160) | (uint256(d + vd) << 128)
                    | (uint256(e + ve) << 96) | (uint256(f + vf) << 64)
                    | (uint256(g + vg) << 32) | uint256(h + vh)
            );
        }
    }

    function _rotr(uint32 x, uint32 n) private pure returns (uint32) {
        unchecked {
            return (x >> n) | (x << (32 - n));
        }
    }

    /// Round constants K[0..63] (first 32 bits of the fractional parts of the
    /// cube roots of the first 64 primes).
    function _k() private pure returns (uint32[64] memory) {
        return [
            uint32(0x428a2f98), 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
            0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
            0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
            0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
            0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ];
    }
}
