import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// D (consumption): BitAnd reduction consumption. Validated against the
// ground-truth challenge log: the 54 challenges (28 IntMul + 20 BitAnd) must
// match indices [0..48], and the proof cursor must advance by the BitAnd reads.

describe("BitAnd reduction consumption (D)", () => {
  it("samples 54 challenges (IntMul+BitAnd) matching the real verifier", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk_fresh.json"), "utf8"));
    const cj = JSON.parse(
      readFileSync(resolve(here, "vectors/nonzk_challenges_fresh.json"), "utf8"),
    );

    const logNAnd = 11; // n_and 1697 → padded 2048 = 2^11
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("IntMulHarness");

    const publicWords = nz.public_words.map((x: string) => BigInt(x));
    const [chals, endPos] = await h.runThroughBitAnd(
      publicWords,
      "0x" + nz.proof_hex,
      logNAnd,
    );

    expect(chals.length).to.equal(54);
    for (let i = 0; i < 54; i++) {
      expect(chals[i]).to.equal(BigInt(cj.challenges[i]), `challenge ${i}`);
    }

    // cursor: IntMul end (32 + 616×16) + BitAnd reads (64 + 2·11 + 3)×16.
    const bitandReads = 64 + 2 * logNAnd + 3;
    expect(endPos).to.equal(32n + 616n * 16n + BigInt(bitandReads) * 16n);
  });
});
