// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BiniusVerifier} from "./BiniusVerifier.sol";
import {PhaseAVerifier} from "./PhaseAVerifier.sol";
import {Proof} from "./Types.sol";

/// @title BiniusZkVerifier — THE production Binius64 ZK verifier entrypoint
/// @notice One `verify` call enforcing every ported soundness check against the real
///         ZK keccak pre-image proof:
///           • the full Fiat–Shamir walk (inner IOP + outer Spartan + combined FRI),
///           • the FRI query decommitment (Merkle binding + fold chain + terminal
///             low-degree) with the Phase-B claim link and the mulcheck assert
///             (BiniusVerifier.verifyZkSound), and
///           • the Phase-A assert with the outer publics reconstructed on-chain
///             (PhaseAVerifier).
///         Every circuit-constant blob (twiddle table, wiring, publics constants,
///         domain, shift operands) is hash-bound at deploy; callers pass the blobs as
///         calldata. So a `true` return means: the proof is valid under the committed
///         circuit for the given public inputs.
/// @dev    Split across two deployed contracts purely for the EIP-170 size limit.
///         `nQueries = 232` gives the full soundness target; smaller values are for
///         constrained test environments only. `verifyForTest` accepts a pre-computed
///         private-segment teval (host-memory limits of in-process simulators); it
///         feeds the same assert, so a wrong hint fails Phase A.
contract BiniusZkVerifier {
    BiniusVerifier public immutable inner;
    PhaseAVerifier public immutable phaseA;
    /// keccak256(abi.encodePacked(twtab)) — the 136-entry per-layer NTT twiddle table.
    bytes32 public immutable twtabHash;

    struct ZkAux {
        uint256[] twtab;
        bytes wiring;
        uint256[10] wOff;
        uint256[] constants;
        uint256[] domain;
        bytes shiftBlobs;
        uint256[4] shiftOff;
    }

    constructor(BiniusVerifier _inner, PhaseAVerifier _phaseA, bytes32 _twtabHash) {
        inner = _inner;
        phaseA = _phaseA;
        twtabHash = _twtabHash;
    }

    function verify(
        uint64[] calldata publicInputs,
        Proof calldata proof,
        ZkAux calldata aux,
        uint256 nQueries
    ) external view returns (bool) {
        require(keccak256(abi.encodePacked(aux.twtab)) == twtabHash, "twtab hash");
        require(
            inner.verifyZkSound(publicInputs, proof, aux.twtab, nQueries), "zk sound"
        );
        require(
            phaseA.verifyPhaseA(
                publicInputs,
                proof.transcript,
                aux.wiring,
                aux.wOff,
                aux.constants,
                aux.domain,
                aux.shiftBlobs,
                aux.shiftOff
            ),
            "phase A"
        );
        return true;
    }

    /// Test-environment variant: Phase A with a pre-computed private-segment teval
    /// (obtained from chunked `phaseA.privateAcc` calls). Identical checks otherwise.
    function verifyForTest(
        uint64[] calldata publicInputs,
        Proof calldata proof,
        ZkAux calldata aux,
        uint256 nQueries,
        uint256 tevalPriv
    ) external view returns (bool) {
        require(keccak256(abi.encodePacked(aux.twtab)) == twtabHash, "twtab hash");
        require(
            inner.verifyZkSound(publicInputs, proof, aux.twtab, nQueries), "zk sound"
        );
        require(
            phaseA.verifyPhaseAInjected(
                publicInputs,
                proof.transcript,
                aux.wiring,
                aux.wOff,
                aux.constants,
                aux.domain,
                aux.shiftBlobs,
                aux.shiftOff,
                tevalPriv
            ),
            "phase A"
        );
        return true;
    }
}
