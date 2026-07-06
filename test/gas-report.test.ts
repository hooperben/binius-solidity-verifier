import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { network } from "hardhat";

// Gas measurement for the production verifier paths (informational — printed, not
// asserted). Correctness-first port: these numbers are the baseline for the
// optimization phase. Run with GAS=1 to enable (skipped otherwise — estimateGas
// re-executes the heavy calls).

const here = dirname(fileURLToPath(import.meta.url));
const ENABLED = process.env.GAS === "1";

describe("gas report (production paths)", () => {
  it("measures verifyZkSound + Phase-A components", async function () {
    if (!ENABLED) {
      this.skip();
      return;
    }
    this.timeout(3600000);
    const { ethers } = await network.getOrCreate("default");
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
    const v = await ethers.deployContract("BiniusVerifier", [vk]);
    const publicWords = pub.public_words.map((x: string) => BigInt(x));
    const proofHex = "0x" + proof.toString("hex");

    for (const nq of [1n, 4n, 16n]) {
      const g = await v.verifyZkSound.estimateGas(
        publicWords, { transcript: proofHex }, TWTAB, nq,
      );
      console.log(`verifyZkSound nQueries=${nq}: ${g.toLocaleString()} gas`);
    }
    const gZk = await v.verifyZk.estimateGas(publicWords, { transcript: proofHex });
    console.log(`verifyZk (consumption only): ${gZk.toLocaleString()} gas`);

    // SHA-256 compress unit cost: computeRoot(256 digests) = 255 compressions.
    const mh = await ethers.deployContract("MerkleVerifyHarness");
    const nodes = Array.from({ length: 256 }, (_, i) =>
      "0x" + i.toString(16).padStart(64, "0"),
    );
    const gRoot = await mh.computeRoot.estimateGas(nodes);
    console.log(
      `computeRoot(256): ${gRoot.toLocaleString()} gas (${(Number(gRoot) / 255).toFixed(0)}/compress incl. overhead)`,
    );

    // Phase-A components (PhaseAVerifier): one 30k-record privateAcc chunk.
    const W = JSON.parse(readFileSync(resolve(here, "vectors/zk_wiring_eval.json"), "utf8"));
    W;
    const wNames = [
      "precommit_0", "precommit_1", "precommit_2",
      "private_0", "private_1", "private_2",
      "public_0", "public_1", "public_2",
    ];
    const wBlobs = wNames.map((n) => readFileSync(resolve(here, `vectors/wiring/${n}.bin`)));
    const wOff: bigint[] = [0n];
    for (const b of wBlobs) wOff.push(wOff[wOff.length - 1] + BigInt(b.length));
    const wiring = "0x" + Buffer.concat(wBlobs).toString("hex");
    const packUints = (a: bigint[]) => ethers.solidityPacked(a.map(() => "uint256"), a);
    const wiringHash = ethers.keccak256(ethers.concat([packUints(wOff), wiring]));
    const pa = await ethers.deployContract("PhaseAVerifier", [
      wiringHash, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash,
    ]);
    const gAcc = await pa.privateAcc.estimateGas(
      publicWords, proofHex, wiring, wOff as any, 3n, 0n, 30000n,
    );
    console.log(`privateAcc(30k records, incl. walk + 2 tensors): ${gAcc.toLocaleString()} gas`);
  });
});
