import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// S-FRI (soundness, part 1): the FRI query phase opens the codeword Merkle tree.
// For the keccak params layer_depth == tree_depth == 7, so the decommitment's
// shared layer IS the full 128-leaf bottom layer of the trace commitment. Folding
// it up with the (little-endian-word) custom-IV inner compression must reproduce
// the trace root read at the start of the proof — binding the opened codeword to
// the committed trace. ENFORCEMENT: tampering any layer digest breaks the root.

describe("FRI Merkle layer → trace root binding (S-FRI part 1)", () => {
  function setup() {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk.json"), "utf8"));
    const proof = Buffer.from(nz.proof_hex, "hex");
    const traceRoot = "0x" + proof.subarray(0, 32).toString("hex");

    const logNAnd = 11;
    const logWordCount = Math.max(Math.ceil(Math.log2(nz.layout.committed_total_len)), 1);
    const reads = 616 + (64 + 2 * logNAnd + 3) + (2 * 12 + 2 * logWordCount + 1) + 128;
    const afterRingSwitch = 32 + reads * 16;
    const basefoldBytes = 10 * 2 * 16 + 32; // 10 rounds × 2 B128 + 1 commit digest at round 4
    const layerStart = afterRingSwitch + basefoldBytes;

    const layer: string[] = [];
    for (let i = 0; i < 128; i++) {
      const o = layerStart + i * 32;
      layer.push("0x" + proof.subarray(o, o + 32).toString("hex"));
    }
    return { traceRoot, layer };
  }

  it("the shared layer folds to the trace root", async () => {
    const { traceRoot, layer } = setup();
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("MerkleVerifyHarness");
    expect(await h.computeRoot(layer)).to.equal(traceRoot);
  });

  it("ENFORCED: tampering a layer digest breaks the root", async () => {
    const { traceRoot, layer } = setup();
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("MerkleVerifyHarness");
    const tampered = [...layer];
    const buf = Buffer.from(tampered[100].slice(2), "hex");
    buf[31] ^= 0x01;
    tampered[100] = "0x" + buf.toString("hex");
    expect(await h.computeRoot(tampered)).to.not.equal(traceRoot);
  });
});
