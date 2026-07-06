import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐ Conformance: the FRI terminal check — the final link in the low-degree proof.
// (a) claim-consistency: the fully-reduced query claim == terminate_codeword[index].
// (b) repetition/low-degree: the terminal codeword (2048 values) splits into 2 chunks
//     of 1024; each folds via foldChunk (final_challenges[10], log_len=11) to the SAME
//     value (a repetition codeword ⇒ the committed codeword has the claimed low degree).
// Vectors from a real keccak --zk verify (BINIUS_LOG_TERM).

const here = dirname(fileURLToPath(import.meta.url));
const T = JSON.parse(readFileSync(resolve(here, "vectors/fri_terminal.json"), "utf8"));
const TWTAB: bigint[] = JSON.parse(
  readFileSync(resolve(here, "vectors/fri_twtab.json"), "utf8"),
).twtab.map((x: string) => BigInt(x));
const CW: bigint[] = T.codeword.map((x: string) => BigInt(x));
const FC: bigint[] = T.final_chals.map((x: string) => BigInt(x));
const REP = BigInt(T.rep);

describe("FRI terminal codeword low-degree conformance", () => {
  it("claim-consistency: terminate_codeword[index] == fully-reduced claim", () => {
    expect(CW[T.index]).to.equal(BigInt(T.claim));
  });

  it("repetition: both terminal chunks fold to the same low-degree value", async function () {
    this.timeout(300000);
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("FriFoldHarness");
    const chunk0 = CW.slice(0, 1024);
    const chunk1 = CW.slice(1024, 2048);
    const v0 = await h.foldChunk(chunk0, FC, TWTAB, 11n, 0n);
    const v1 = await h.foldChunk(chunk1, FC, TWTAB, 11n, 1n);
    expect(v0).to.equal(REP, "chunk0 fold");
    expect(v1).to.equal(REP, "chunk1 fold");
    expect(v0).to.equal(v1, "repetition (low degree)");
  });
});
