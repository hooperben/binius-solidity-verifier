import { expect } from "chai";
import { ethers as ethersLib } from "ethers";
import { network } from "hardhat";
import { loadVector } from "./vectors/load.js";

// "I know the pre-image" demo, in the shape requested:
//   secret = "123";  hash = keccak256(secret) stored publicly on a contract;
//   iKnowThePreImage(proof) accepts a proof that you know x with keccak(x)==hash.
//
// Backed by the SOUND direct keccak verifier (proof = circuit witness; not hiding).

describe("PreimageGate — iKnowThePreImage(secret='123')", () => {
  const secret = "123";

  async function deployWithHash(hashHex: string) {
    const v = loadVector("keccak_123.json");
    const { ethers } = await network.getOrCreate("default");
    const gate = await ethers.deployContract("PreimageGate", [hashHex, v.digestOffset]);
    return { gate, v };
  }

  it("hash stored == keccak256('123')", async () => {
    const v = loadVector("keccak_123.json");
    const hash = ethersLib.keccak256(ethersLib.toUtf8Bytes(secret));
    expect(hash).to.equal("0x" + v.digestHex); // circuit digest == EVM keccak256
  });

  it("accepts a proof of knowledge of the pre-image", async () => {
    const hash = ethersLib.keccak256(ethersLib.toUtf8Bytes(secret));
    const { gate, v } = await deployWithHash(hash);
    const ok = await gate.iKnowThePreImage(v.vv, v.constants, v.data);
    expect(ok).to.equal(true);
  });

  it("ENFORCED: rejects the proof against a different hash (wrong pre-image)", async () => {
    const otherHash = ethersLib.keccak256(ethersLib.toUtf8Bytes("456"));
    const { gate, v } = await deployWithHash(otherHash);
    let reverted = false;
    try {
      await gate.iKnowThePreImage(v.vv, v.constants, v.data);
    } catch {
      reverted = true;
    }
    expect(reverted).to.equal(true);
  });

  it("ENFORCED: rejects a tampered witness (invalid proof)", async () => {
    const hash = ethersLib.keccak256(ethersLib.toUtf8Bytes(secret));
    const { gate, v } = await deployWithHash(hash);
    const tampered = [...v.vv];
    tampered[tampered.length - 1] ^= 1n; // corrupt an internal witness word
    let reverted = false;
    try {
      await gate.iKnowThePreImage(tampered, v.constants, v.data);
    } catch {
      reverted = true;
    }
    expect(reverted).to.equal(true);
  });
});
