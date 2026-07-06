import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// F (consumption): Ring-switch + public-input batching. 87 challenges
// (28+20+25+8) must match the ground-truth log [0..81], cursor advanced by the
// 128-element s_hat_v read.

describe("Ring-switch consumption (F)", () => {
  it("samples 87 challenges through ring-switch matching the real verifier", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk_fresh.json"), "utf8"));
    const cj = JSON.parse(
      readFileSync(resolve(here, "vectors/nonzk_challenges_fresh.json"), "utf8"),
    );

    const logNAnd = 11;
    const logWordCount = Math.max(Math.ceil(Math.log2(nz.layout.committed_total_len)), 1);

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("IntMulHarness");

    const publicWords = nz.public_words.map((x: string) => BigInt(x));
    const [chals, endPos] = await h.runThroughRingSwitch(
      publicWords,
      "0x" + nz.proof_hex,
      logNAnd,
      logWordCount,
    );

    expect(chals.length).to.equal(87);
    for (let i = 0; i < 87; i++) {
      expect(chals[i]).to.equal(BigInt(cj.challenges[i]), `challenge ${i}`);
    }

    const reads = 616 + (64 + 2 * logNAnd + 3) + (2 * 12 + 2 * logWordCount + 1) + 128;
    expect(endPos).to.equal(32n + BigInt(reads) * 16n);
  });
});
