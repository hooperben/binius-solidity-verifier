import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐ CAPSTONE conformance: thread a single FRI query end-to-end through the FULL fold
// chain, enforcing claim-consistency at every hop. This is the assembly of every
// validated FRI primitive (codeword combine, foldChunk over the per-layer twiddle
// table, claim threading) into the one reduce_queries walk the sound verifier runs
// per query:
//   claim_0 = Σ_i extrapolateLine(coset_i, γ)·eqTensor(outer)[i]
//   claim_0 == fold0[index&7]  →  claim_1 = foldChunk(fold0, f0chals, 17, index>>3)
//   claim_1 == fold1[(index>>3)&7]  →  claim_2 = foldChunk(fold1, f1chals, 14, index>>6)
//   claim_2 == terminate_codeword[index>>6]
// Vectors: query-0's full chain from ONE keccak --zk run (BINIUS_LOG_CLAIM2 / CHAINS /
// REDUCE / TERM), all self-consistent (the ZK prover randomizes each run).

const here = dirname(fileURLToPath(import.meta.url));
const Q = JSON.parse(readFileSync(resolve(here, "vectors/fri_query_chain.json"), "utf8"));
const TWTAB: bigint[] = JSON.parse(
  readFileSync(resolve(here, "vectors/fri_twtab.json"), "utf8"),
).twtab.map((x: string) => BigInt(x));

const cosets = Q.cosets.map((x: string) => BigInt(x)) as bigint[];
const outer = Q.outer.map((x: string) => BigInt(x)) as [bigint, bigint];
const gamma = BigInt(Q.gamma);
const fold0 = Q.fold0.map((x: string) => BigInt(x)) as bigint[];
const fold0Chals = Q.fold0Chals.map((x: string) => BigInt(x)) as bigint[];
const fold1 = Q.fold1.map((x: string) => BigInt(x)) as bigint[];
const fold1Chals = Q.fold1Chals.map((x: string) => BigInt(x)) as bigint[];
const index = BigInt(Q.index);
const claim2 = BigInt(Q.claim2);
const termIndex = BigInt(Q.termIndex);

async function deploy() {
  const { ethers } = await network.getOrCreate("default");
  return ethers.deployContract("FriFoldHarness");
}

describe("FRI query chain conformance (capstone: claim_0 → fold0 → fold1 → terminal)", () => {
  it("threads the full chain, consistency holds at every hop, ends at terminal value", async () => {
    const h = await deploy();
    const [c2, ti] = await h.verifyQueryChain(
      cosets,
      gamma,
      outer,
      fold0,
      fold0Chals,
      fold1,
      fold1Chals,
      index,
      TWTAB,
    );
    // The fully-reduced claim equals the terminal codeword value the prover sent...
    expect(c2).to.equal(claim2, "final reduced claim");
    expect(c2).to.equal(BigInt(Q.termCwVal), "claim_2 == terminate_codeword[termIndex]");
    // ...at the fully-shifted index.
    expect(ti).to.equal(termIndex, "terminal index = index >> 6");
  });

  it("rejects a tampered oracle coset (breaks claim_0 → fold0 consistency)", async () => {
    const h = await deploy();
    const bad = [...cosets];
    bad[0] = bad[0] ^ 1n; // flip one bit of oracle 0's coset
    let reverted = false;
    try {
      await h.verifyQueryChain.staticCall(
        bad, gamma, outer, fold0, fold0Chals, fold1, fold1Chals, index, TWTAB,
      );
    } catch {
      reverted = true;
    }
    expect(reverted, "tampered coset must revert").to.equal(true);
  });

  it("rejects a tampered fold0 challenge (breaks fold0 → fold1 consistency)", async () => {
    const h = await deploy();
    const badChals = [...fold0Chals];
    badChals[0] = badChals[0] ^ 1n;
    let reverted = false;
    try {
      await h.verifyQueryChain.staticCall(
        cosets, gamma, outer, fold0, badChals, fold1, fold1Chals, index, TWTAB,
      );
    } catch {
      reverted = true;
    }
    expect(reverted, "tampered fold0 challenge must revert").to.equal(true);
  });

  it("rejects a tampered fold1 coset value at the claim position", async () => {
    const h = await deploy();
    const bad = [...fold1];
    const pos = Number((index >> 3n) & 7n);
    bad[pos] = bad[pos] ^ 1n;
    let reverted = false;
    try {
      await h.verifyQueryChain.staticCall(
        cosets, gamma, outer, fold0, fold0Chals, bad, fold1Chals, index, TWTAB,
      );
    } catch {
      reverted = true;
    }
    expect(reverted, "tampered fold1 coset must revert").to.equal(true);
  });
});
