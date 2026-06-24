// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Proof} from "./Types.sol";

/// @title IBiniusVerifier — on-chain Binius64 proof verification interface
interface IBiniusVerifier {
    /// @notice Verify a Binius64 proof for the given public inputs.
    /// @param publicInputs The public (inout) words, e.g. a 32-byte digest packed
    ///        as 4 little-endian 64-bit words. Must equal `1 << logPublicWords`.
    /// @param proof The Binius64 proof (raw transcript bytes).
    /// @return ok True iff the proof is valid for `publicInputs`.
    function verify(uint64[] calldata publicInputs, Proof calldata proof) external view returns (bool ok);
}
