// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Transcript — SHA-256 Fiat–Shamir challenger
/// @notice Faithful model of Binius64's `HasherChallenger<Sha256>`
///         (`crates/transcript/src/fiat_shamir/hasher_challenger.rs`).
///
///         The challenger wraps a single ongoing SHA-256 hasher with a
///         feed-forward squeeze:
///
///         * init: `hasher.update(sha256(""))`; the initial 32-byte sample
///           buffer is `sha256("")`.
///         * observe(bytes): append bytes to the hasher. (SHA-256 is agnostic to
///           update chunking, so we model the hasher as one running message
///           `acc` and hash it whole at squeeze time.)
///         * sample(n): read from a 32-byte buffer; when exhausted, refill:
///           `digest = sha256(acc); acc = digest; buffer = digest` (feed-forward).
///         * on a sample→observe transition, first append `LE64(index)` (the
///           number of bytes consumed from the sample buffer) to `acc` — this is
///           the domain separation that makes observe-after-sample unambiguous.
///         * on an observe→sample transition, force a refill on the next read.
///
/// @dev Conformance-pending: validate the produced challenge stream against the
///      Rust challenger with generated vectors (VERIFIER_PLAN.md §7). This memory
///      model is O(n^2) in total transcript length (it re-hashes `acc` each
///      squeeze); an optimized version emulates SHA-256 block compression to keep
///      O(32) state. Correctness first, gas later.
library Transcript {
    struct State {
        bytes acc; // running message fed to the current SHA-256 incarnation
        bytes32 buffer; // current 32-byte squeeze buffer
        uint256 index; // read position into `buffer` (0..32)
        bool sampling; // true = last op was a sample (squeeze) / in sampler mode
    }

    /// @notice Construct the initial challenger state (matches `Default`).
    function init() internal pure returns (State memory s) {
        bytes32 seed = sha256(""); // sha256 of empty input
        s.acc = abi.encodePacked(seed); // hasher.update(seed)
        s.buffer = seed; // initial sample buffer is the seed digest
        s.index = 0;
        s.sampling = true;
    }

    /// @notice Observe (absorb) bytes into the transcript.
    function observe(State memory s, bytes memory data) internal pure {
        if (s.sampling) {
            // sampler -> observer: domain-separate by the consumed sample count.
            s.acc = abi.encodePacked(s.acc, _le64(uint64(s.index)));
            s.sampling = false;
        }
        s.acc = abi.encodePacked(s.acc, data);
    }

    /// @notice Observe a 32-byte commitment (e.g. a Merkle root).
    function observe32(State memory s, bytes32 word) internal pure {
        observe(s, abi.encodePacked(word));
    }

    /// @notice Sample `n` pseudo-random bytes.
    function sample(State memory s, uint256 n) internal pure returns (bytes memory out) {
        if (!s.sampling) {
            // observer -> sampler: force a refill on the next read.
            s.sampling = true;
            s.index = 32;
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

    /// @notice Sample one GF(2^128) challenge (16 little-endian bytes).
    /// @dev The 16-byte → field-element mapping must match `DeserializeBytes`
    ///      for `BinaryField128bGhash`; treated here as little-endian into the
    ///      low 128 bits. Conformance-pending.
    function sampleScalar(State memory s) internal pure returns (uint256 v) {
        bytes memory b = sample(s, 16);
        for (uint256 i = 0; i < 16; i++) {
            v |= uint256(uint8(b[i])) << (8 * i);
        }
    }

    function _fill(State memory s) private pure {
        bytes32 digest = sha256(s.acc); // hasher.finalize_reset()
        s.acc = abi.encodePacked(digest); // hasher.update(digest) (feed-forward)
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
