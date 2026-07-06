// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Transcript — SHA-256 Fiat–Shamir challenger
/// @notice Faithful model of Binius64's `HasherChallenger<Sha256>`
///         (`crates/transcript/src/fiat_shamir/hasher_challenger.rs`). Uses the
///         cheap SHA-256 precompile (0x02) for hashing, but accumulates the
///         current incarnation's bytes into a PRE-SIZED scratch buffer written
///         in place (no per-observe reallocation), so absorbing N bytes is O(N)
///         rather than O(N^2). `_fill` hashes the live region `acc[0..len]` via a
///         zero-copy staticcall. Behaviour matches the simple accumulator model
///         (validated by the B0/B1/B2 vectors):
///
///         * init: absorb `sha256("")` (the seed); initial squeeze buffer = seed.
///         * observe(bytes): absorb (sample→observe transition first absorbs
///           `LE64(index)` — the domain separator).
///         * sample: read from the 32-byte squeeze buffer; on exhaustion
///           `digest = sha256(acc[0..len]); reset; absorb(digest)` (feed-forward).
///
/// @dev `ACC_CAP` bounds the bytes observed between two squeeze-refills; the verify
///      flow interleaves samples frequently so spans stay well under this.
library Transcript {
    uint256 private constant ACC_CAP = 8192;

    struct State {
        bytes acc; // pre-sized scratch holding the current incarnation's bytes
        uint256 len; // valid bytes in `acc`
        bytes32 buffer; // 32-byte squeeze buffer
        uint256 index; // read position into `buffer` (0..32)
        bool sampling; // true = in sampler mode
        uint256 pos; // read cursor into the proof byte tape
        uint256[] rec; // optional op-order value log (readScalar + sampleScalar)
        uint256 recN; // valid entries in `rec` (0-capacity rec = recording off)
    }

    function init() internal pure returns (State memory s) {
        bytes32 seed = sha256(""); // sha256 of empty input
        s.acc = new bytes(ACC_CAP + 32); // +32: word-copy overshoot slack
        _absorb(s, abi.encodePacked(seed)); // hasher.update(seed)
        s.buffer = seed;
        s.index = 0;
        s.sampling = true;
    }

    /// Enable op-order value recording: every subsequent `readScalar` and
    /// `sampleScalar` value is appended to `rec` in call order — exactly the
    /// wrapped verifier's inout-wire allocation order (recv_one → inout;
    /// sample → inout). Used to reconstruct the outer public vector.
    function startRecording(State memory s, uint256 cap) internal pure {
        s.rec = new uint256[](cap);
        s.recN = 0;
    }

    // --- observe ---

    function observe(State memory s, bytes memory data) internal pure {
        if (s.sampling) {
            _absorb(s, _le64(uint64(s.index)));
            s.sampling = false;
        }
        _absorb(s, data);
    }

    function observe32(State memory s, bytes32 word) internal pure {
        observe(s, abi.encodePacked(word));
    }

    // --- sample (squeeze) ---

    function sample(State memory s, uint256 n) internal pure returns (bytes memory out) {
        if (!s.sampling) {
            s.sampling = true;
            s.index = 32; // force a refill on the next read
        }
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            if (s.index == 32) {
                _fill(s);
            }
            out[i] = s.buffer[s.index];
            s.index++;
        }
    }

    /// Sample one GF(2^128) challenge (16 little-endian bytes → low 128 bits).
    function sampleScalar(State memory s) internal pure returns (uint256 v) {
        if (s.sampling && s.index + 16 <= 32) {
            // Fast path: 16 contiguous bytes available in the squeeze buffer.
            v = _rev16((uint256(s.buffer) >> (8 * (16 - s.index))) & ((uint256(1) << 128) - 1));
            s.index += 16;
        } else {
            bytes memory b = sample(s, 16);
            for (uint256 i = 0; i < 16; i++) {
                v |= uint256(uint8(b[i])) << (8 * i);
            }
        }
        if (s.rec.length != 0) {
            s.rec[s.recN++] = v;
        }
    }

    /// Sample `bits` (≤32): 4 bytes LE u32 from the sampler, masked to low `bits`.
    function sampleBits(State memory s, uint256 bits) internal pure returns (uint32 v) {
        bytes memory b = sample(s, 4);
        v = uint32(uint8(b[0])) | (uint32(uint8(b[1])) << 8) | (uint32(uint8(b[2])) << 16)
            | (uint32(uint8(b[3])) << 24);
        if (bits < 32) {
            v = v & uint32((uint256(1) << bits) - 1);
        }
    }

    // --- proof tape: message reads (observe) ---

    function readScalar(State memory s, bytes calldata proof) internal pure returns (uint256 v) {
        bytes calldata chunk = proof[s.pos:s.pos + 16];
        observe(s, chunk);
        assembly ("memory-safe") {
            v := shr(128, calldataload(chunk.offset))
        }
        v = _rev16(v);
        s.pos += 16;
        if (s.rec.length != 0) {
            s.rec[s.recN++] = v;
        }
    }

    /// Reverse the byte order of a 16-byte value (BE↔LE for B128 parsing).
    function _rev16(uint256 x) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            // swap bytes pairwise, then 2-, 4-, 8-byte blocks (16-byte lanes).
            v := or(
                and(shr(8, x), 0x00ff00ff00ff00ff00ff00ff00ff00ff),
                and(shl(8, x), 0xff00ff00ff00ff00ff00ff00ff00ff00)
            )
            v := or(
                and(shr(16, v), 0x0000ffff0000ffff0000ffff0000ffff),
                and(shl(16, v), 0xffff0000ffff0000ffff0000ffff0000)
            )
            v := or(
                and(shr(32, v), 0x00000000ffffffff00000000ffffffff),
                and(shl(32, v), 0xffffffff00000000ffffffff00000000)
            )
            v := or(shr(64, v), and(shl(64, v), 0xffffffffffffffff0000000000000000))
        }
    }

    function readScalars(State memory s, bytes calldata proof, uint256 n)
        internal
        pure
        returns (uint256[] memory out)
    {
        out = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = readScalar(s, proof);
        }
    }

    function readDigest(State memory s, bytes calldata proof) internal pure returns (bytes32 d) {
        bytes calldata chunk = proof[s.pos:s.pos + 32];
        observe(s, chunk);
        assembly ("memory-safe") {
            d := calldataload(chunk.offset)
        }
        s.pos += 32;
    }

    // --- proof tape: decommitment reads (no observe) ---

    function decReadScalar(State memory s, bytes calldata proof) internal pure returns (uint256 v) {
        uint256 pos = s.pos;
        assembly ("memory-safe") {
            v := shr(128, calldataload(add(proof.offset, pos)))
        }
        v = _rev16(v);
        s.pos = pos + 16;
    }

    function decReadDigest(State memory s, bytes calldata proof) internal pure returns (bytes32 d) {
        bytes calldata chunk = proof[s.pos:s.pos + 32];
        assembly ("memory-safe") {
            d := calldataload(chunk.offset)
        }
        s.pos += 32;
    }

    /// Advance the proof cursor by `n` bytes without reading/observing — fast-skip
    /// for decommitment data not needed during consumption.
    function skipBytes(State memory s, uint256 n) internal pure {
        s.pos += n;
    }

    /// Return the next `n` bytes as a calldata slice and advance the cursor (no
    /// observe). Used for decommitment reads that need both the raw bytes (for a
    /// Merkle leaf hash) and their parsed field values.
    function decReadRaw(State memory s, bytes calldata proof, uint256 n)
        internal
        pure
        returns (bytes calldata chunk)
    {
        chunk = proof[s.pos:s.pos + n];
        s.pos += n;
    }

    /// Parse 16 little-endian bytes at `off` within `b` as a B128 field value.
    function le16(bytes calldata b, uint256 off) internal pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := shr(128, calldataload(add(b.offset, off)))
        }
        v = _rev16(v);
    }

    // --- internal ---

    /// Append `data` into the scratch buffer in place (word-copy; the buffer has
    /// 32 bytes of slack past ACC_CAP so trailing-word overshoot is harmless — only
    /// `acc[0..len]` is ever hashed and later absorbs overwrite the tail).
    function _absorb(State memory s, bytes memory data) private pure {
        bytes memory acc = s.acc;
        uint256 len = s.len;
        uint256 m = data.length;
        assembly ("memory-safe") {
            let src := add(data, 32)
            let dst := add(add(acc, 32), len)
            for { let i := 0 } lt(i, m) { i := add(i, 32) } {
                mstore(add(dst, i), mload(add(src, i)))
            }
        }
        s.len = len + m;
    }

    /// Squeeze refill: `digest = sha256(acc[0..len])`, then feed-forward (reset and
    /// absorb the digest). Zero-copy: the scratch buffer's length word is temporarily
    /// set to `len` so the `sha256` builtin hashes exactly the live region, then
    /// restored.
    function _fill(State memory s) private pure {
        uint256 len = s.len;
        bytes memory acc = s.acc;
        assembly ("memory-safe") {
            mstore(acc, len)
        }
        bytes32 digest = sha256(acc);
        assembly ("memory-safe") {
            mstore(acc, add(ACC_CAP, 32))
        }
        s.len = 0;
        _absorb(s, abi.encodePacked(digest));
        s.buffer = digest;
        s.index = 0;
    }

    function _le64(uint64 x) private pure returns (bytes memory out) {
        out = new bytes(8);
        for (uint256 i = 0; i < 8; i++) {
            out[i] = bytes1(uint8(x >> (8 * i)));
        }
    }
}
