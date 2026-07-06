import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐ TAMPER MATRIX: single-bit corruptions across every distinct region of the real
// ZK proof — the production verifyZkSound must reject each one. Offsets are chosen
// inside data that is ALWAYS read at nQueries=1 (structured region, shared Merkle
// layers, query-0 entries, the full terminal codeword), so each case exercises a
// real check rather than skipped bytes. Also: wrong public inputs must be rejected
// (Fiat–Shamir cascade).
//
// Proof layout (387280 B): [0..32) precommit root | [32..64) trace root |
// [..15824) structured FS region (inner reads, C1 Spartan, C2 combined-FRI) |
// [15824..211920) codeword decommitment (4 oracles: 8192B layer + per-query data) |
// [211920..354512) fold decommitment (2 oracles) | [354512..387280) terminal codeword.

const here = dirname(fileURLToPath(import.meta.url));

const CASES: [string, number][] = [
  ["precommit root", 5],
  ["trace root", 40],
  ["inner IntMul read region", 2000],
  ["C1 Spartan region (mulcheck inputs)", 13000],
  ["C2 combined-FRI scalars", 15000],
  ["codeword oracle-0 shared layer", 16000],
  ["codeword oracle-0 query-0 coset", 24016],
  ["fold-oracle-0 shared layer", 211930],
  ["terminal codeword (first coset)", 354512 + 1000],
  ["terminal codeword (second coset)", 354512 + 16384 + 1000],
];

describe("Tamper matrix — verifyZkSound rejects corruption in every region", () => {
  async function setup() {
    const pub = JSON.parse(
      readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.public.json"), "utf8"),
    );
    const proof = readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.proof.bin"));
    const TWTAB: bigint[] = JSON.parse(
      readFileSync(resolve(here, "vectors/fri_twtab.json"), "utf8"),
    ).twtab.map((x: string) => BigInt(x));
    const logWordCount = Math.max(Math.ceil(Math.log2(1803)), 1);
    const vk = {
      logPublicWords: 7, logWitnessElems: 0, logWitnessWords: 0,
      nAndConstraints: 1697, nMulConstraints: 0, logInvRate: 1, logCodeLen: 0,
      friArity: 0, nTestQueries: 0, logNAnd: 11, logWordCount, logMul: 16,
    };
    const { ethers } = await network.getOrCreate("default");
    const v = await ethers.deployContract("BiniusVerifier", [vk]);
    const publicWords = pub.public_words.map((x: string) => BigInt(x));
    return { v, publicWords, proof, TWTAB };
  }

  it("rejects a bit-flip in each proof region (nQueries=1)", async function () {
    this.timeout(1800000);
    const { v, publicWords, proof, TWTAB } = await setup();
    for (const [label, offset] of CASES) {
      const tampered = Buffer.from(proof);
      tampered[offset] ^= 0x01;
      let rejected = false;
      try {
        const ok = await v.verifyZkSound.staticCall(
          publicWords, { transcript: "0x" + tampered.toString("hex") }, TWTAB, 1n,
        );
        rejected = !ok;
      } catch {
        rejected = true;
      }
      expect(rejected, `corruption at byte ${offset} (${label}) must be rejected`).to.equal(
        true,
      );
    }
  });

  it("rejects wrong public inputs (digest word flipped)", async function () {
    this.timeout(600000);
    const { v, publicWords, proof, TWTAB } = await setup();
    const badWords = [...publicWords];
    badWords[74] ^= 1n; // first digest word (public.json: digest at words [74..78))
    let rejected = false;
    try {
      const ok = await v.verifyZkSound.staticCall(
        badWords, { transcript: "0x" + proof.toString("hex") }, TWTAB, 1n,
      );
      rejected = !ok;
    } catch {
      rejected = true;
    }
    expect(rejected, "wrong digest must be rejected").to.equal(true);
  });
});
