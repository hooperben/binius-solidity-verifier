import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// Contract-level end-to-end: the actual BiniusVerifier.verify() walks the entire
// real non-ZK proof with byte-exact Fiat–Shamir and consumes it fully.
// (Consumption-complete; soundness asserts are being layered in — see
// PORT_PROGRESS.md. verify() reverting on a truncated proof shows the walk is real.)

describe("BiniusVerifier.verify() — full proof walk (contract-level)", () => {
  async function deploy() {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk.json"), "utf8"));
    const logWordCount = Math.max(Math.ceil(Math.log2(nz.layout.committed_total_len)), 1);

    const vk = {
      logPublicWords: nz.log_public_words, // 7
      logWitnessElems: 0,
      logWitnessWords: 0,
      nAndConstraints: nz.n_and,
      nMulConstraints: nz.n_mul,
      logInvRate: nz.log_inv_rate,
      logCodeLen: 0,
      friArity: 0,
      nTestQueries: 0,
      logNAnd: 11, // n_and 1697 → padded 2048
      logWordCount,
      logMul: 0, // ZK-only; unused by the non-ZK verify()
    };

    const { ethers } = await network.getOrCreate("default");
    const v = await ethers.deployContract("BiniusVerifier", [vk]);
    return { v, nz };
  }

  it("accepts the real proof (full FS-correct consumption)", async () => {
    const { v, nz } = await deploy();
    const publicWords = nz.public_words.map((x: string) => BigInt(x));
    const ok = await v.verify(publicWords, { transcript: "0x" + nz.proof_hex });
    expect(ok).to.equal(true);
  });

  it("rejects a truncated proof (cursor must reach proof end)", async () => {
    const { v, nz } = await deploy();
    const publicWords = nz.public_words.map((x: string) => BigInt(x));
    const truncated = "0x" + nz.proof_hex.slice(0, nz.proof_hex.length - 64); // drop 32 bytes
    let reverted = false;
    try {
      await v.verify(publicWords, { transcript: truncated });
    } catch {
      reverted = true;
    }
    expect(reverted).to.equal(true);
  });
});
