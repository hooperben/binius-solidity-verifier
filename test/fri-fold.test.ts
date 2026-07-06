import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// Conformance: FriFold.twiddle (per-layer NTT twiddle table, XOR of basis vectors
// selected by block bits) and FriFold.foldChunk vs upstream real fold_pair vectors
// (BINIUS_LOG_BASIS / BINIUS_LOG_FOLD from keccak --zk). Layer 16 = twtab[120..].

const TWTAB: bigint[] = JSON.parse(
  readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "vectors/fri_twtab.json"), "utf8"),
).twtab.map((x: string) => BigInt(x));
const R = 0x92076c3d6df2b05ee943bef966235ed4n;
// round=17 (layer=16); [index, t, u, v, out]
const VEC: [bigint, bigint, bigint, bigint, bigint][] = [
  [49152n, 0x180008000n, 0x819151bb5d8ff16c0b4b4d5d63c450a1n, 0xa82c3367f8ee74ad5a8c7501aaf43e65n, 0x6b84663d826a83fb061a11a5e19da13an],
  [2048n, 0x1fff000n, 0xa12f5b9e80e04c446c3aa2c735563c73n, 0xb98238dcfddc3ba3a59244f14e3e55a0n, 0x3c24c728d01a54c2210c10d5f2631de1n],
  [8192n, 0x1fffc000n, 0x5dfb9131106e09d7b38d5ca9d9701c44n, 0x91f38031acf0957614e02ce9c98cefdbn, 0xef7cba411e3ca317faf7cd13fd6ed4e6n],
  [24576n, 0x60004000n, 0x1f808a2946da080c75d5958bcbfa4ce1n, 0x92982d4c02485d375715080109c212b3n, 0xa57055c76e5cddddc069dfbaaaa90c5bn],
  [16384n, 0x7fff8000n, 0x182c572423b98eac161f56ed46c3ac21n, 0x7bf86f77fa27780da83df530c43d23f3n, 0x47b73677682608a666b935e5673c71den],
  [4096n, 0x7ffe000n, 0xad9f552a733979fac3d1acc1ff5ed0e1n, 0x9049ae3e681e230869a069d50089cbddn, 0x4dfefcd138f484d7b92d5dd3283bd764n],
  [0n, 0x0n, 0xd31bbfd4601c81943a95adc64cd5c42an, 0x9d039110057ddc0788a392c09f2ab822n, 0xdf0a4bff1a611d09dd56ac9883b16e72n],
  [32768n, 0x1ffff0000n, 0xa5cecfa0df9d2faaf9289470876f20aan, 0x542ffb00f8d1a966585ab7eda0961a13n, 0x83012935cf1799ad614f394236026899n],
];

describe("FriFold conformance (twiddle + foldChunk)", () => {
  it("twiddle(basis, 16, block) matches upstream NTT twiddles", async () => {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("FriFoldHarness");
    for (const [idx, t] of VEC) {
      expect(await h.twiddle(TWTAB, 16n, idx)).to.equal(t, `block ${idx}`);
    }
  });

  it("foldChunk([u,v],[r]) == upstream fold_pair output", async () => {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("FriFoldHarness");
    for (const [idx, , u, v, out] of VEC) {
      // n=1 coset: blk = chunkIndex, layer = logLen-1 = 16 ⇒ logLen=17.
      expect(await h.foldChunk([u, v], [R], TWTAB, 17n, idx)).to.equal(out, `block ${idx}`);
    }
  });
});
