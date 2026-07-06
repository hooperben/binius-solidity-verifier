import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

describe("ZK FRI sampler — query indices vs ground truth", () => {
  it("232 sampled indices match the upstream QIDX", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const pub = JSON.parse(readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.public.json"), "utf8"));
    const proof = readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.proof.bin"));
    const qi = JSON.parse(readFileSync(resolve(here, "vectors/zk_query_indices.json"), "utf8"));
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("IntMulHarness");
    const pw = pub.public_words.map((x: string) => BigInt(x));
    const idxs = await h.runZkSampleIndices.staticCall(pw, "0x" + proof.toString("hex"), 11n, 11n, 16n);
    const got = idxs.map((x: bigint) => Number(x));
    let firstMismatch = -1;
    for (let i = 0; i < 232; i++) if (got[i] !== qi.indices[i]) { firstMismatch = i; break; }
    console.log("first mismatch:", firstMismatch, "got[0..3]:", got.slice(0,3), "exp[0..3]:", qi.indices.slice(0,3));
    expect(firstMismatch).to.equal(-1);
  });
});
