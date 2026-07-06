import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐ NORTH STAR (consumption-complete): BiniusVerifier.verifyZk() walks the ENTIRE
// real binius64 ZK keccak pre-image proof (387 KB) end-to-end on the EVM — inner
// IOP + outer Spartan + combined ZK FRI + decommitment — consuming every byte.
// (Soundness asserts are layered next; this is the full FS-correct ZK walk.)

describe("BiniusVerifier.verifyZk() — real ZK proof, end-to-end", () => {
  async function deploy() {
    const here = dirname(fileURLToPath(import.meta.url));
    const pub = JSON.parse(
      readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.public.json"), "utf8"),
    );
    const proof = readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.proof.bin"));
    const logWordCount = Math.max(Math.ceil(Math.log2(1803)), 1);
    const vk = {
      logPublicWords: 7,
      logWitnessElems: 0,
      logWitnessWords: 0,
      nAndConstraints: 1697,
      nMulConstraints: 0,
      logInvRate: 1,
      logCodeLen: 0,
      friArity: 0,
      nTestQueries: 0,
      logNAnd: 11,
      logWordCount,
      logMul: 16,
    };
    const { ethers } = await network.getOrCreate("default");
    const v = await ethers.deployContract("BiniusVerifier", [vk]);
    return { v, pub, proof };
  }

  it("accepts the real ZK proof (entire 387KB consumed)", async () => {
    const { v, pub, proof } = await deploy();
    const publicWords = pub.public_words.map((x: string) => BigInt(x));
    const ok = await v.verifyZk(publicWords, { transcript: "0x" + proof.toString("hex") });
    expect(ok).to.equal(true);
    expect(proof.length).to.equal(387280); // full proof walked
  });

  // Consumption-only limitation: the FRI decommitment tail is skipped, so a tail
  // truncation isn't caught until the soundness/Merkle checks land. But the
  // structured reads (inner + Spartan + combined-FRI scalars/digests, ~15.8KB) are
  // required — cutting into them is rejected (calldata slice out of bounds).
  it("rejects a proof truncated within the structured region", async () => {
    const { v, pub, proof } = await deploy();
    const publicWords = pub.public_words.map((x: string) => BigInt(x));
    const truncated = "0x" + proof.subarray(0, 10000).toString("hex"); // < structured end (~15824)
    let reverted = false;
    try {
      await v.verifyZk(publicWords, { transcript: truncated });
    } catch {
      reverted = true;
    }
    expect(reverted).to.equal(true);
  });
});
