import { expect } from "chai";
import { ethers as ethersLib } from "ethers";
import { network } from "hardhat";
import { loadVector } from "./vectors/load.js";

// End-to-end: a real Binius64 keccak256 pre-image constraint system (built by
// the `binius-circuits` keccak gadget, witnessed for a concrete message and
// checked by binius's own `verify_constraints`) is re-verified on the EVM by the
// Solidity port of that direct checker.
//
// This is the NON-SUCCINCT path: the "proof" is the full witness vector. It
// proves the witness satisfies the keccak circuit binding message -> digest, on
// chain. (The succinct BaseFold/FRI verifier is the separate scaffold.)

// Rebuild the 32-byte digest from the 4 little-endian 64-bit words at the inout
// offset of the value vector.
function digestFromVv(vv: bigint[], offset: number): string {
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    const w = vv[offset + i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((w >> BigInt(8 * b)) & 0xffn);
    }
  }
  return ethersLib.hexlify(out);
}

describe("Direct keccak256 pre-image verification (end-to-end)", () => {
  async function deploy() {
    const { ethers } = await network.getOrCreate("default");
    return ethers.deployContract("DirectVerifierHarness");
  }

  const cases: { file: string; message: string }[] = [
    { file: "keccak_abc.json", message: "abc" },
    { file: "keccak_transfer.json", message: "transfer(address,uint256)" },
  ];

  for (const { file, message } of cases) {
    describe(`message = "${message}"`, () => {
      it("verifies the valid witness on-chain", async () => {
        const h = await deploy();
        const v = loadVector(file);
        const ok = await h.verify(v.vv, v.constants, v.data);
        expect(ok).to.equal(true);
      });

      it("the on-chain-verified witness binds the message to its EVM keccak256 digest", async () => {
        const v = loadVector(file);
        // The digest embedded in the (verified) witness ...
        const embedded = digestFromVv(v.vv, v.digestOffset);
        // ... equals both the vector's recorded digest ...
        expect(embedded).to.equal("0x" + v.digestHex);
        // ... and the EVM's own keccak256 of the message.
        expect(embedded).to.equal(ethersLib.keccak256(ethersLib.toUtf8Bytes(message)));
      });

      it("rejects a tampered digest", async () => {
        const h = await deploy();
        const v = loadVector(file);
        const tampered = [...v.vv];
        tampered[v.digestOffset] ^= 1n; // flip one bit of the claimed digest
        const ok = await h.verify(tampered, v.constants, v.data);
        expect(ok).to.equal(false);
      });

      it("rejects a tampered witness word", async () => {
        const h = await deploy();
        const v = loadVector(file);
        const tampered = [...v.vv];
        // Flip an internal witness word (past the public segment).
        tampered[v.vv.length - 1] ^= 1n;
        const ok = await h.verify(tampered, v.constants, v.data);
        expect(ok).to.equal(false);
      });
    });
  }
});
