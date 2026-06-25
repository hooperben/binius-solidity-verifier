import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// S-FRI (soundness, part 2): each query's coset opening must hash to the committed
// layer digest at its sampled index — leaf = sha256(coset of 16 B128) == layer[idx].
// With the layer→root binding (part 1) this binds the queried codeword values to
// the trace root. ENFORCEMENT: corrupting any coset breaks its leaf check.

describe("FRI per-query leaf openings (S-FRI part 2)", () => {
  function setup() {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk.json"), "utf8"));
    const idx = JSON.parse(readFileSync(resolve(here, "vectors/fri_indices.json"), "utf8"));
    const proof = Buffer.from(nz.proof_hex, "hex");

    const logNAnd = 11;
    const logWordCount = Math.max(Math.ceil(Math.log2(nz.layout.committed_total_len)), 1);
    const reads = 616 + (64 + 2 * logNAnd + 3) + (2 * 12 + 2 * logWordCount + 1) + 128;
    const layerStart = 32 + reads * 16 + (10 * 2 * 16 + 32);
    const cosetStart = layerStart + 128 * 32;
    const nQ = idx.indices.length; // 232

    const layer: string[] = [];
    for (let i = 0; i < 128; i++) {
      const o = layerStart + i * 32;
      layer.push("0x" + proof.subarray(o, o + 32).toString("hex"));
    }
    const cosets = proof.subarray(cosetStart, cosetStart + nQ * 256);
    return { layer, cosets: "0x" + cosets.toString("hex"), indices: idx.indices };
  }

  it("every query coset hashes to the committed layer digest at its index", async () => {
    const { layer, cosets, indices } = setup();
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("MerkleVerifyHarness");
    expect(await h.checkLeaves(layer, cosets, indices)).to.equal(true);
  });

  it("ENFORCED: corrupting a coset breaks its leaf check", async () => {
    const { layer, cosets, indices } = setup();
    const buf = Buffer.from(cosets.slice(2), "hex");
    buf[0] ^= 0x01; // corrupt the first query's coset
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("MerkleVerifyHarness");
    expect(await h.checkLeaves(layer, "0x" + buf.toString("hex"), indices)).to.equal(false);
  });
});
