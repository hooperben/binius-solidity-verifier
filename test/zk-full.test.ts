import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// Phase 3 (ZK), step 3: FULL ZK consumption — inner + Spartan + combined ZK FRI.
// All 157 challenges of a single ZK verify must match the real verifier, and the
// structured reads must land exactly at the start of the FRI decommitment stream
// (the rest is non-observed Merkle openings + terminal codeword, skipped to proof
// end). This is the consumption-complete ZK proof walk (north star).

// Correctness-first: the test network disables the EIP-7825 tx gas cap (see
// hardhat.config.ts) so this expensive full walk can run. Gas optimization later.
describe("ZK verifier — full consumption (Phase 3 step 3)", () => {
  it("all 157 ZK challenges match; structured reads end before the decommitment", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const pub = JSON.parse(
      readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.public.json"), "utf8"),
    );
    const zc = JSON.parse(readFileSync(resolve(here, "vectors/zk_challenges.json"), "utf8"));
    const proof = readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.proof.bin"));

    const logNAnd = 11;
    const logWordCount = Math.max(Math.ceil(Math.log2(1803)), 1);
    const logMul = 16;

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("IntMulHarness");

    const publicWords = pub.public_words.map((x: string) => BigInt(x));
    // Structured reads only touch the prefix before the (huge) decommitment.
    const prefix = "0x" + proof.subarray(0, 20000).toString("hex");
    const [chals, cursor] = await h.runZkFull(
      publicWords,
      prefix,
      logNAnd,
      logWordCount,
      logMul,
    );

    expect(chals.length).to.equal(157);
    for (let i = 0; i < 157; i++) {
      expect(chals[i]).to.equal(BigInt(zc.challenges[i]), `ZK challenge ${i}`);
    }

    // Structured-read cursor: 64 (precommit+trace) + inner 881 scalars + Spartan
    // (2 digests + 38 scalars) + C2 (4 sigma + 32 batch + 4 alpha + 16 mlecheck
    // scalars + 3 commit digests).
    const innerScalars = 616 + (64 + 2 * logNAnd + 3) + (2 * 12 + 2 * logWordCount + 1) + 128 + 1;
    const spartan = 2 * 32 + (2 * logMul + 6) * 16;
    const c2 = (4 + 32 + 4 + 16) * 16 + 3 * 32;
    expect(cursor).to.equal(64n + BigInt(innerScalars) * 16n + BigInt(spartan) + BigInt(c2));
  });
});
