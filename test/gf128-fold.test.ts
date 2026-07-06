import { expect } from "chai";
import { network } from "hardhat";

// Conformance: GF128.foldPair (inverse additive-NTT butterfly + line extrapolation)
// vs upstream fri::fold::fold_pair. Vectors dumped via BINIUS_LOG_FOLD from a real
// keccak --zk verify (binius64-src). Validates extrapolateLine + foldPair arithmetic
// against the actual FRI fold the verifier performs.

const R = 0x92076c3d6df2b05ee943bef966235ed4n;
const VEC: [bigint, bigint, bigint, bigint][] = [
  // u, v, t, out
  [0xd31bbfd4601c81943a95adc64cd5c42an, 0x9d039110057ddc0788a392c09f2ab822n, 0x0n, 0xdf0a4bff1a611d09dd56ac9883b16e72n],
  [0xa12f5b9e80e04c446c3aa2c735563c73n, 0xb98238dcfddc3ba3a59244f14e3e55a0n, 0x01fff000n, 0x3c24c728d01a54c2210c10d5f2631de1n],
  [0x5dfb9131106e09d7b38d5ca9d9701c44n, 0x91f38031acf0957614e02ce9c98cefdbn, 0x1fffc000n, 0xef7cba411e3ca317faf7cd13fd6ed4e6n],
  [0x182c572423b98eac161f56ed46c3ac21n, 0x7bf86f77fa27780da83df530c43d23f3n, 0x7fff8000n, 0x47b73677682608a666b935e5673c71den],
  [0xad9f552a733979fac3d1acc1ff5ed0e1n, 0x9049ae3e681e230869a069d50089cbddn, 0x07ffe000n, 0x4dfefcd138f484d7b92d5dd3283bd764n],
];

describe("GF128.foldPair conformance (FRI fold_pair)", () => {
  it("matches upstream fold_pair on real verify vectors", async () => {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("GF128Harness");
    for (const [u, v, t, out] of VEC) {
      expect(await h.foldPair(u, v, t, R)).to.equal(out);
    }
  });

  it("extrapolateLine boundary: z=0 → x0, z=1 → x1", async () => {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("GF128Harness");
    const x0 = 0xdeadbeefn, x1 = 0xfeedface1234n;
    expect(await h.extrapolateLine(x0, x1, 0n)).to.equal(x0);
    expect(await h.extrapolateLine(x0, x1, 1n)).to.equal(x1);
  });
});
