import { expect } from "chai";
import { ethers as ethersLib } from "ethers";
import { network } from "hardhat";

// Smoke tests for the Fiat–Shamir challenger: determinism, distinctness, and
// sensitivity to observed input. The challenge stream's byte-exact conformance
// to binius's HasherChallenger<Sha256> still needs Rust-generated vectors
// (VERIFIER_PLAN.md §7) — these only pin internal consistency.

describe("Transcript (SHA-256 challenger)", () => {
  async function deploy() {
    const { ethers } = await network.getOrCreate("default");
    return ethers.deployContract("TranscriptHarness");
  }

  it("is deterministic for the same inputs", async () => {
    const t = await deploy();
    const a = await t.sampleScalars("0x", 4);
    const b = await t.sampleScalars("0x", 4);
    expect(a).to.deep.equal(b);
  });

  it("produces distinct successive challenges", async () => {
    const t = await deploy();
    const scalars = await t.sampleScalars("0x", 4);
    const unique = new Set(scalars.map((x: bigint) => x.toString()));
    expect(unique.size).to.equal(scalars.length);
  });

  it("is sensitive to observed data", async () => {
    const t = await deploy();
    const withNothing = await t.sampleScalars("0x", 1);
    const withData = await t.sampleScalars(
      ethersLib.hexlify(ethersLib.toUtf8Bytes("public-input")),
      1,
    );
    expect(withData[0]).to.not.equal(withNothing[0]);
  });
});
