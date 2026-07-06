// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {WiringMle} from "../libraries/WiringMle.sol";
import {SpartanTransparent} from "../libraries/SpartanTransparent.sol";
import {RsEq} from "../libraries/RsEq.sol";
import {MonsterEval} from "../libraries/MonsterEval.sol";
import {PublicsBuilder} from "../libraries/PublicsBuilder.sol";
import {PhaseA} from "../libraries/PhaseA.sol";

/// Consolidated conformance harness for the Phase-A soundness machinery: the wiring
/// MLE, the transparent evals (libra / pubcheck / rs_eq), the shift monster eval, the
/// outer-publics builder, and the mulcheck reduction. One deployable per test run;
/// each function mirrors an upstream computation validated by its conformance test.
contract ConformanceHarness {
    // --- wiring MLE (zk-wiring-mle.test.ts) ---
    function eqTensor(uint256[] calldata point) external pure returns (uint256[] memory) {
        uint256[] memory p = point;
        return WiringMle.eqTensor(p);
    }

    function evalSegment(
        bytes calldata blobA,
        bytes calldata blobB,
        bytes calldata blobC,
        uint256 lambda,
        uint256[] calldata rx,
        uint256[] calldata ry
    ) external pure returns (uint256) {
        uint256[] memory rxm = rx;
        uint256[] memory rym = ry;
        return WiringMle.evalSegment(blobA, blobB, blobC, lambda, rxm, rym);
    }

    // --- transparent evals (zk-mask-teval / rs-eq tests) ---
    function libraEval(
        uint256[] calldata chalPoint,
        uint256[] calldata queryK,
        uint256[] calldata queryJ,
        uint256 nVars,
        uint256 degree
    ) external pure returns (uint256) {
        return SpartanTransparent.libraEval(_m(chalPoint), _m(queryK), _m(queryJ), nVars, degree);
    }

    function pubcheckEq(uint256[] calldata pubcheckPoint, uint256[] calldata query)
        external
        pure
        returns (uint256)
    {
        return SpartanTransparent.pubcheckEq(_m(pubcheckPoint), _m(query));
    }

    function evalRsEq(
        uint256[] calldata zVals,
        uint256[] calldata query,
        uint256[] calldata rowBatch
    ) external pure returns (uint256) {
        return RsEq.evalRsEq(_m(zVals), _m(query), _m(rowBatch));
    }

    // --- monster eval (zk-monster.test.ts) ---
    function hOp(uint256[] calldata lTilde, uint256[] calldata rJ, uint256[] calldata rS)
        external
        pure
        returns (uint256[8] memory)
    {
        return MonsterEval.hOp(_m(lTilde), _m(rJ), _m(rS));
    }

    function monster(
        bytes calldata blobs,
        uint256[4] calldata off,
        uint256 lambda,
        uint256[] calldata lTilde,
        uint256[] calldata rJ,
        uint256[] calldata rS,
        uint256[] calldata rxpT,
        uint256[] calldata ryT
    ) external pure returns (uint256) {
        uint256[8] memory h = MonsterEval.hOp(_m(lTilde), _m(rJ), _m(rS));
        return MonsterEval.monster(blobs, off, lambda, _m(rxpT), _m(ryT), _m(rS), h);
    }

    // --- outer publics (zk-publics-builder.test.ts) ---
    function buildPublics(
        uint64[] calldata publicWords,
        bytes calldata proof,
        uint256[] calldata constants,
        uint256[] calldata domain,
        bytes calldata shiftBlobs,
        uint256[4] calldata shiftOff
    ) external pure returns (uint256[] memory) {
        return PublicsBuilder.build(publicWords, proof, constants, domain, shiftBlobs, shiftOff);
    }

    // --- mulcheck reduction (zk-mulcheck.test.ts; also enforced in verifyZkSound) ---
    function runMulcheckAssert(uint64[] calldata publicWords, bytes calldata proof)
        external
        pure
        returns (uint256 evalOut, uint256 abc)
    {
        return PhaseA.mulcheckAssert(publicWords, proof);
    }

    function _m(uint256[] calldata a) private pure returns (uint256[] memory out) {
        out = new uint256[](a.length);
        for (uint256 i = 0; i < a.length; i++) out[i] = a[i];
    }
}
