import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// C1 (consumption): the IntMul reduction's transcript consumption (n_vars=0)
// drives Fiat–Shamir. The 34 challenges it samples must match the ground-truth
// list captured from the real instrumented verifier (nonzk_challenges.json).
// Soundness asserts are layered later; this validates the FS-driving structure.

describe("IntMul reduction consumption (C1)", () => {
  it("samples the 34 IntMul challenges matching the real verifier", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk_fresh.json"), "utf8"));
    const cj = JSON.parse(
      readFileSync(resolve(here, "vectors/nonzk_challenges_fresh.json"), "utf8"),
    );

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("IntMulHarness");

    const publicWords = nz.public_words.map((x: string) => BigInt(x));
    const [chals, endPos] = await h.runThroughIntMul(publicWords, "0x" + nz.proof_hex);

    // 34 IntMul challenges = first 34 of the ground-truth list.
    expect(chals.length).to.equal(34);
    for (let i = 0; i < 34; i++) {
      expect(chals[i]).to.equal(BigInt(cj.challenges[i]), `IntMul challenge ${i}`);
    }

    // Proof cursor: 32 (trace root) + 616 B128 reads × 16 bytes.
    expect(endPos).to.equal(32n + 616n * 16n);
  });
});
