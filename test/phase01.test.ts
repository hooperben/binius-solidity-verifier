import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// B2 conformance: phases 0–1 against a REAL non-ZK proof. Observe public inputs,
// read the trace Merkle root, sample the first challenge — all must match the
// upstream verifier (vector from binius64 examples/nonzk_dump.rs).

describe("Verifier phases 0–1 conformance (B2)", () => {
  it("binds public inputs + trace root and samples the first challenge", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const j = JSON.parse(readFileSync(resolve(here, "vectors/nonzk.json"), "utf8"));

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("VerifierPhaseHarness");

    const publicWords = j.public_words.map((x: string) => BigInt(x));
    const [root, firstChallenge] = await h.runPhase01(publicWords, "0x" + j.proof_hex);

    expect(root).to.equal("0x" + j.trace_root_hex, "trace Merkle root");
    expect(firstChallenge).to.equal(BigInt(j.first_challenge), "first FS challenge");
  });
});
