import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// B0 conformance: Transcript.sol (SHA-256 Fiat–Shamir challenger) must match the
// upstream StdChallenger byte-for-byte. The fixed script is dumped by
// binius64 examples/challenger_dump.rs into test/vectors/challenger.json and
// replayed identically by TranscriptHarness.runChallengerScript().

describe("Transcript challenger conformance (B0)", () => {
  it("matches upstream StdChallenger on the fixed script", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const j = JSON.parse(
      readFileSync(resolve(here, "vectors/challenger.json"), "utf8"),
    );

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("TranscriptHarness");
    const r = await h.runChallengerScript();

    expect(r[0]).to.equal("0x" + j.s0, "s0");
    expect(r[1]).to.equal("0x" + j.s1, "s1");
    expect(r[2]).to.equal("0x" + j.s2, "s2");
    expect(r[3]).to.equal("0x" + j.s3, "s3");
    expect(r[4]).to.equal("0x" + j.s4, "s4");
    expect(r[5]).to.equal(BigInt(j.b0), "b0 (sample_bits 20)");
    expect(r[6]).to.equal(BigInt(j.b1), "b1 (sample_bits 10)");
  });
});
