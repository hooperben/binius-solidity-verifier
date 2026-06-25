import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// G (consumption): FRI/PCS opening completes FULL proof consumption. The 91
// Fiat–Shamir challenges must match the ground-truth log [0..91], AND the proof
// cursor must land EXACTLY at the proof length (80000 bytes) — i.e. the verifier
// walks the entire real proof with correct Fiat–Shamir.

describe("FRI/PCS consumption — full proof walk (G)", () => {
  it("samples all 91 challenges and consumes the entire proof", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk.json"), "utf8"));
    const cj = JSON.parse(
      readFileSync(resolve(here, "vectors/nonzk_challenges.json"), "utf8"),
    );

    const logNAnd = 11;
    const logWordCount = Math.max(Math.ceil(Math.log2(nz.layout.committed_total_len)), 1);

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("IntMulHarness");

    const publicWords = nz.public_words.map((x: string) => BigInt(x));
    const [chals, endPos] = await h.runThroughFRI(
      publicWords,
      "0x" + nz.proof_hex,
      logNAnd,
      logWordCount,
    );

    // 91 real-verify challenges (the 92nd logged entry is the B2 replication).
    expect(chals.length).to.equal(91);
    for (let i = 0; i < 91; i++) {
      expect(chals[i]).to.equal(BigInt(cj.challenges[i]), `challenge ${i}`);
    }

    // The whole proof is consumed.
    expect(endPos).to.equal(BigInt(nz.proof_len));
    expect(Number(endPos)).to.equal(nz.proof_hex.length / 2);
  });
});
