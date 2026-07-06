import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

const TWTAB: bigint[] = JSON.parse(
  readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "vectors/fri_twtab.json"), "utf8"),
).twtab.map((x: string) => BigInt(x));

// Conformance: the FRI fold-oracle reductions (claim chain). Each fold oracle checks
// claim == coset[index & (2^arity - 1)], then folds the coset via foldChunk (arity-3,
// log_len = depth + arity) to the next claim. Vectors (BINIUS_LOG_CHAINS) from a real
// keccak --zk verify. claim_0 (codeword combine) → fold0 → fold1, each folded value
// reproduced by FriFold.foldChunk, and each claim-consistency position confirmed.

const OLD_BASIS_UNUSED = [
  0x0n, 0x6n, 0x1cn, 0x78n, 0x1f0n, 0x7e0n, 0x1fc0n, 0x7f80n, 0x1ff00n,
  0x7fe00n, 0x1ffc00n, 0x7ff800n, 0x1fff000n, 0x7ffe000n, 0x1fffc000n,
  0x7fff8000n, 0x1ffff0000n,
];

const CLAIM0 = 0x333a5f50e92596a0ad8164ccd27751a1n;

// fold0: index=11635, coset_index=1454, log_len=17, chals=all[3..6]
const F0 = {
  coset: [
    0xea43cd4fa846efdd57c2a829b98c0a00n, 0xd8bf071764b56100706e3aac0168b750n,
    0xe751f308fa5f80688f6aac41da39d1bdn, 0x333a5f50e92596a0ad8164ccd27751a1n,
    0xd712ae3fa6e1969db1dc491dd9a48b1cn, 0x0bbca71d4c2132e1551bf48ad29dd6edn,
    0x5bde227c542f7b4a1cce134a1f17c70fn, 0x4560a4d5f35f4266d53f0cf60cbf653cn,
  ],
  chals: [0xbad8fc3c7c3d881c2dfb6f329f57f8a3n, 0xfa4a9c2db1f5e2507c31efbaf7e5eedan, 0x23f325f038f4dd2b3cefe03aaf98e46cn],
  logLen: 17n, chunkIndex: 1454n, maskPos: 3, folded: 0xf57444119032da7b841b2445b29dfb49n,
};

// fold1: index=1454, coset_index=181, log_len=14, chals=all[6..9]
const F1 = {
  coset: [
    0xfadf5fd9c3b12d03656ab1b6fd0f7e0en, 0xe3e9b47739e839349e540ec864291dc1n,
    0x494501baf641044a964e8f2b25ab6e55n, 0x2e0323103e9ea11168637119bc4292a5n,
    0x1cdc5979c599ee8321da9f37b26ea76cn, 0x313aaab099ac154921fc1a81ea163505n,
    0xf57444119032da7b841b2445b29dfb49n, 0x02502766cd8c7b4cdf6c1c5ab956cbdcn,
  ],
  chals: [0xec64a5e298d29d5e9a52869db20c9657n, 0x51afefe7c2d35fdd64163fb2c6d21a58n, 0x8afc703499a431e8f3a5f31041e1b611n],
  logLen: 14n, chunkIndex: 181n, maskPos: 6, folded: 0x40ac8eac72851df46a4b1597a052a412n,
};

describe("FRI fold-oracle claim chain conformance", () => {
  it("fold0: consistency + foldChunk → next claim", async () => {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("FriFoldHarness");
    // claim_0 sits at coset[maskPos] (claim-consistency check).
    expect(F0.coset[F0.maskPos]).to.equal(CLAIM0);
    expect(await h.foldChunk(F0.coset, F0.chals, TWTAB, F0.logLen, F0.chunkIndex)).to.equal(F0.folded);
  });

  it("fold1: consistency + foldChunk → next claim", async () => {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("FriFoldHarness");
    // claim_1 (= fold0 result) sits at coset[maskPos].
    expect(F1.coset[F1.maskPos]).to.equal(F0.folded);
    expect(await h.foldChunk(F1.coset, F1.chals, TWTAB, F1.logLen, F1.chunkIndex)).to.equal(F1.folded);
  });
});
