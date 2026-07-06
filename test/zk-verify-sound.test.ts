import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐⭐⭐ SOUND ZK verify on the production contract: BiniusVerifier.verifyZkSound walks
// the real ZK keccak proof AND verifies the FRI query decommitment — binding each
// queried coset to its commitment (Merkle) and reducing it through the fold chain
// (claim_0 → fold0 → fold1 → terminal) with the terminal low-degree check — AND the
// Phase-B claim link: s' (recomputed from the α reads + outer/Phase-A challenges)
// threaded through the 16 mlecheck rounds must equal the FRI terminal fold value
// (final_sumcheck_value == final_fri_value, the ZK verifier's claim-binding assert).
// Unlike the consumption-only verifyZk, this REJECTS a proof with a corrupted FRI
// opening. Runs a 64-query subset here: the EDR in-process simulator is host-OOM-killed
// (SIGKILL, not out-of-gas) somewhere past ~64 queries in one call; the contract itself
// supports the full 232 (pass nQueries=232 on a real node for the complete soundness
// target). The Phase-A assert runs on-chain in zk-phasea-onchain.test.ts.

const here = dirname(fileURLToPath(import.meta.url));
const TWTAB: bigint[] = JSON.parse(
  readFileSync(resolve(here, "vectors/fri_twtab.json"), "utf8"),
).twtab.map((x: string) => BigInt(x));

async function deploy() {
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
  const publicWords = pub.public_words.map((x: string) => BigInt(x));
  return { v, publicWords, proof };
}

describe("BiniusVerifier.verifyZkSound() — FRI soundness on the real proof", () => {
  it("accepts the real ZK proof (FRI decommitment verified for a 64-query subset)", async function () {
    this.timeout(600000);
    const { v, publicWords, proof } = await deploy();
    const ok = await v.verifyZkSound.staticCall(
      publicWords,
      { transcript: "0x" + proof.toString("hex") },
      TWTAB,
      64n,
    );
    expect(ok).to.equal(true);
  });

  it("ENFORCED: rejects a proof with a corrupted queried coset (Merkle + fold chain)", async function () {
    this.timeout(600000);
    const { v, publicWords, proof } = await deploy();
    // Corrupt the first codeword coset value (oracle 0, query 0) at byte 24016
    // (decommitment base 15824 + oracle-0 layer 8192). This breaks both the Merkle
    // path and the claim_0 → fold0 consistency.
    const tampered = Buffer.from(proof);
    tampered[24016] ^= 0x01;
    let reverted = false;
    try {
      await v.verifyZkSound.staticCall(
        publicWords,
        { transcript: "0x" + tampered.toString("hex") },
        TWTAB,
        4n,
      );
    } catch {
      reverted = true;
    }
    expect(reverted, "corrupted FRI opening must be rejected").to.equal(true);
  });
});
