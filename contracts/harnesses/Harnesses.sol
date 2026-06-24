// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SHA256} from "../libraries/SHA256.sol";
import {GF128} from "../libraries/GF128.sol";
import {MerkleVerify} from "../libraries/MerkleVerify.sol";
import {Transcript} from "../libraries/Transcript.sol";

/// @notice Thin external wrappers so the `internal` library functions can be
///         exercised from the test suite. Test-only; not part of the verifier.

contract SHA256Harness {
    function stdIv() external pure returns (bytes32) {
        return SHA256.STD_IV;
    }

    function compress(bytes32 state, bytes32 w0, bytes32 w1) external pure returns (bytes32) {
        return SHA256.compress(state, w0, w1);
    }
}

contract GF128Harness {
    function add(uint256 a, uint256 b) external pure returns (uint256) {
        return GF128.add(a, b);
    }

    function mul(uint256 a, uint256 b) external pure returns (uint256) {
        return GF128.mul(a, b);
    }

    function sqr(uint256 a) external pure returns (uint256) {
        return GF128.sqr(a);
    }

    function inv(uint256 a) external pure returns (uint256) {
        return GF128.inv(a);
    }
}

contract MerkleVerifyHarness {
    function customIv() external pure returns (bytes32) {
        return MerkleVerify.CUSTOM_IV;
    }

    function hashLeaf(bytes calldata leaf) external pure returns (bytes32) {
        return MerkleVerify.hashLeaf(leaf);
    }

    function hashInner(bytes32 left, bytes32 right) external pure returns (bytes32) {
        return MerkleVerify.hashInner(left, right);
    }

    function verifyPath(
        bytes32 leafHash,
        uint256 index,
        bytes32[] calldata siblings,
        bytes32 root
    ) external pure returns (bool) {
        return MerkleVerify.verifyPath(leafHash, index, siblings, root);
    }
}

contract TranscriptHarness {
    /// Run the challenger: init -> (optionally) observe `observed` -> sample `n`
    /// GF(2^128) scalars. Returns the scalar stream.
    function sampleScalars(bytes calldata observed, uint256 n)
        external
        pure
        returns (uint256[] memory out)
    {
        Transcript.State memory t = Transcript.init();
        if (observed.length > 0) {
            Transcript.observe(t, observed);
        }
        out = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = Transcript.sampleScalar(t);
        }
    }
}
