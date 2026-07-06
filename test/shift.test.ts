import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// E (consumption): Shift reduction. The 79 challenges (28 IntMul + 20 BitAnd +
// 25 Shift) must match the ground-truth log [0..73], cursor advanced by the
// Shift reads.

describe("Shift reduction consumption (E)", () => {
  it("samples 79 challenges through Shift matching the real verifier", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk_fresh.json"), "utf8"));
    const cj = JSON.parse(
      readFileSync(resolve(here, "vectors/nonzk_challenges_fresh.json"), "utf8"),
    );

    const logNAnd = 11;
    const committed = nz.layout.committed_total_len; // 1803
    const logWordCount = Math.max(Math.ceil(Math.log2(committed)), 1); // 11

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("IntMulHarness");

    const publicWords = nz.public_words.map((x: string) => BigInt(x));
    const [chals, endPos] = await h.runThroughShift(
      publicWords,
      "0x" + nz.proof_hex,
      logNAnd,
      logWordCount,
    );

    expect(chals.length).to.equal(79);
    for (let i = 0; i < 79; i++) {
      expect(chals[i]).to.equal(BigInt(cj.challenges[i]), `challenge ${i}`);
    }

    const bitandReads = 64 + 2 * logNAnd + 3;
    const shiftReads = 2 * 12 + 2 * logWordCount + 1;
    expect(endPos).to.equal(
      32n + (616n + BigInt(bitandReads) + BigInt(shiftReads)) * 16n,
    );
  });
});
