import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// B1 conformance: reading message bytes from the proof tape must consume the
// cursor AND feed Fiat–Shamir identically to upstream. Vector from
// binius64 examples/reader_dump.rs. The sampled challenges (c0, c1) only match if
// the read+observe coupling is byte-exact.

describe("Transcript proof reader conformance (B1)", () => {
  it("reads message scalars/digest and samples matching challenges", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const j = JSON.parse(readFileSync(resolve(here, "vectors/reader.json"), "utf8"));

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("TranscriptHarness");
    const r = await h.runReaderScript("0x" + j.proof_hex);

    const scalars = r[0];
    expect(scalars[0]).to.equal(BigInt(j.scalars[0]));
    expect(scalars[1]).to.equal(BigInt(j.scalars[1]));
    expect(scalars[2]).to.equal(BigInt(j.scalars[2]));
    expect(r[1]).to.equal("0x" + j.digest_hex, "digest");
    expect(r[2]).to.equal(BigInt(j.c0), "c0 (read+observe coupling)");
    expect(r[3]).to.equal(BigInt(j.extra), "extra scalar");
    expect(r[4]).to.equal(BigInt(j.c1), "c1");
    expect(r[5]).to.equal(BigInt(j.proof_hex.length / 2), "cursor consumed whole proof");
  });
});
