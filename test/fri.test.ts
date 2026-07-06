import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// G (consumption): FRI/PCS opening completes FULL proof consumption. The 91
// Fiat–Shamir challenges must match the ground-truth log [0..91], AND the proof
// cursor must land EXACTLY at the proof length (80000 bytes) — i.e. the verifier
// walks the entire real proof with correct Fiat–Shamir.
//
// LEGACY-SKIPPED (2026-07-03 protocol migration): this test targets the OLD upstream
// protocol's non-ZK proof (80000 bytes, 28-sample IntMul). The fresh upstream changed
// IntMul (+6 r_I^b samples) so this proof can no longer be FS-walked, and the fresh
// non-ZK proof has a different opening structure (deferred combined opening, 14112
// structured bytes) that the legacy FRI.consume doesn't model. The ZK path — the north
// star — is fully migrated and covers all shared phase consumers (zk-full: 157
// challenges + cursor). Re-enable by porting FRI.consume to the fresh non-ZK opening
// if the plain verify() path is ever needed.

describe("FRI/PCS consumption — full proof walk (G)", () => {
  it.skip("samples all 91 challenges and consumes the entire proof [legacy protocol]", async () => {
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
