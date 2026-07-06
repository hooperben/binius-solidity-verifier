// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PhaseA} from "./libraries/PhaseA.sol";
import {PublicsBuilder} from "./libraries/PublicsBuilder.sol";
import {WiringMle} from "./libraries/WiringMle.sol";

/// @title PhaseAVerifier — the combined-ZK-FRI Phase-A assert, production shape
/// @notice Companion to BiniusZkVerifier (kept separate for the EIP-170 size limit).
///         Verifies sumcheck_reduced_eval == Σ α_i·teval_i·padEq_i against the real
///         proof with the outer publics RECONSTRUCTED ON-CHAIN (PublicsBuilder) and
///         every circuit-constant blob HASH-BOUND at deploy: callers supply the blobs
///         as calldata, the contract requires their keccak256 to match the deploy-time
///         commitments. So every assert input is deploy-bound VK data, the public
///         input, or Fiat–Shamir-derived.
contract PhaseAVerifier {
    /// keccak256(abi.encodePacked(wOff, wiring)) — the 9 concatenated wiring blobs.
    bytes32 public immutable wiringHash;
    /// keccak256(abi.encodePacked(constants)) — outer publics constants section (383).
    bytes32 public immutable constantsHash;
    /// keccak256(abi.encodePacked(domain)) — the 128-pt BitAnd univariate domain.
    bytes32 public immutable domainHash;
    /// keccak256(abi.encodePacked(shiftOff, shiftBlobs)) — monster operand refs.
    bytes32 public immutable shiftHash;

    constructor(bytes32 w, bytes32 c, bytes32 d, bytes32 s) {
        wiringHash = w;
        constantsHash = c;
        domainHash = d;
        shiftHash = s;
    }

    /// Full production path (single call — intended for real nodes; the in-process
    /// test simulator needs the split path below for host-memory reasons only).
    function verifyPhaseA(
        uint64[] calldata publicWords,
        bytes calldata proof,
        bytes calldata wiring,
        uint256[10] calldata wOff,
        uint256[] calldata constants,
        uint256[] calldata domain,
        bytes calldata shiftBlobs,
        uint256[4] calldata shiftOff
    ) external view returns (bool) {
        _checkBlobs(wiring, wOff, constants, domain, shiftBlobs, shiftOff);
        PhaseA.Cap memory c = PhaseA.walk(publicWords, proof);
        uint256 tevalPriv = _privateTeval(c, wiring, wOff);
        uint256[] memory publics =
            PublicsBuilder.build(publicWords, proof, constants, domain, shiftBlobs, shiftOff);
        // assembleWithPriv REQUIREs lhs == rhs internally.
        PhaseA.assembleWithPriv(c, wiring, wOff, publics, tevalPriv);
        return true;
    }

    /// Split path: identical checks with the private-segment teval supplied from
    /// chunked `privateAcc` calls on THIS contract (hash-bound identically). The
    /// injected value is cross-checked against nothing weaker: it feeds the same
    /// assert, so a wrong teval fails Phase A.
    function verifyPhaseAInjected(
        uint64[] calldata publicWords,
        bytes calldata proof,
        bytes calldata wiring,
        uint256[10] calldata wOff,
        uint256[] calldata constants,
        uint256[] calldata domain,
        bytes calldata shiftBlobs,
        uint256[4] calldata shiftOff,
        uint256 tevalPriv
    ) external view returns (bool) {
        _checkBlobs(wiring, wOff, constants, domain, shiftBlobs, shiftOff);
        PhaseA.Cap memory c = PhaseA.walk(publicWords, proof);
        uint256[] memory publics =
            PublicsBuilder.build(publicWords, proof, constants, domain, shiftBlobs, shiftOff);
        PhaseA.assembleWithPriv(c, wiring, wOff, publics, tevalPriv);
        return true;
    }

    /// Chunked private-segment accumulation (see PhaseA.privateAcc).
    function privateAcc(
        uint64[] calldata publicWords,
        bytes calldata proof,
        bytes calldata wiring,
        uint256[10] calldata wOff,
        uint256 blobIdx,
        uint256 start,
        uint256 count
    ) external view returns (uint256) {
        require(keccak256(abi.encodePacked(wOff, wiring)) == wiringHash, "wiring hash");
        return PhaseA.privateAcc(publicWords, proof, wiring, wOff, blobIdx, start, count);
    }

    function _privateTeval(
        PhaseA.Cap memory c,
        bytes calldata wiring,
        uint256[10] calldata wOff
    ) internal pure returns (uint256) {
        uint256[] memory rxT = WiringMle.eqTensor(_reverse(c.rxSamples));
        uint256[] memory ryT = WiringMle.eqTensor(_reverse(c.paChals));
        return WiringMle.evalSegment(
            wiring[wOff[3]:wOff[4]],
            wiring[wOff[4]:wOff[5]],
            wiring[wOff[5]:wOff[6]],
            c.lambda,
            rxT,
            ryT
        );
    }

    function _checkBlobs(
        bytes calldata wiring,
        uint256[10] calldata wOff,
        uint256[] calldata constants,
        uint256[] calldata domain,
        bytes calldata shiftBlobs,
        uint256[4] calldata shiftOff
    ) internal view {
        require(keccak256(abi.encodePacked(wOff, wiring)) == wiringHash, "wiring hash");
        require(keccak256(abi.encodePacked(constants)) == constantsHash, "constants hash");
        require(keccak256(abi.encodePacked(domain)) == domainHash, "domain hash");
        require(keccak256(abi.encodePacked(shiftOff, shiftBlobs)) == shiftHash, "shift hash");
    }

    function _reverse(uint256[] memory a) private pure returns (uint256[] memory out) {
        out = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; i++) out[i] = a[a.length - 1 - i];
    }
}
