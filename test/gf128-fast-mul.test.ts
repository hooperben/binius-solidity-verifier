import { expect } from "chai";
import { network } from "hardhat";

// The optimized 4-bit-windowed GF128.mul must agree exactly with the bit-serial
// reference (mulRef) — which is itself byte-exact vs upstream BinaryField128bGhash
// (gf128-conformance.test.ts). Random + edge-case cross-check.

const MASK = (1n << 128n) - 1n;
function prng(seed: bigint): () => bigint {
  let s = seed;
  return () => {
    s = (s * 6364136223846793005n + 1442695040888963407n) & MASK;
    s ^= s >> 61n;
    s = (s * 2862933555777941757n + 3037000493n) & MASK;
    return s;
  };
}

describe("GF128 fast mul == reference mul", () => {
  it("agrees on random and edge-case inputs", async function () {
    this.timeout(300000);
    const { ethers } = await network.getOrCreate("default");
    const g = await ethers.deployContract("GF128Harness");
    const r = prng(0xc0ffeen);
    const cases: [bigint, bigint][] = [
      [0n, 0n],
      [1n, 1n],
      [MASK, MASK],
      [1n << 127n, 1n << 127n],
      [0x87n, 1n << 127n],
      [MASK, 1n],
    ];
    for (let i = 0; i < 24; i++) cases.push([r(), r()]);
    for (const [a, b] of cases) {
      expect(await g.mul(a, b)).to.equal(await g.mulRef(a, b), `mul(${a},${b})`);
    }
  });
});
