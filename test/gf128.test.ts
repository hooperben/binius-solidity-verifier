import { expect } from "chai";
import { network } from "hardhat";

// GF(2^128) field-axiom tests. These validate that GF128 is a self-consistent
// field implementation (commutative ring + inverses) independent of the
// byte-representation. Byte-exact conformance to binius's BinaryField128bGhash
// is a separate check that needs Rust-generated vectors (VERIFIER_PLAN.md §7).

const MASK128 = (1n << 128n) - 1n;
const ONE = 1n; // multiplicative identity (X^0)

// A few fixed 128-bit elements to exercise the axioms.
const A = 0x0123456789abcdeffedcba9876543210n & MASK128;
const B = 0xdeadbeefcafebabe1337c0de0badf00dn & MASK128;
const C = 0xa5a5a5a5a5a5a5a55a5a5a5a5a5a5a5an & MASK128;

describe("GF128 field arithmetic", () => {
  async function deploy() {
    const { ethers } = await network.getOrCreate("default");
    return ethers.deployContract("GF128Harness");
  }

  it("add is XOR", async () => {
    const f = await deploy();
    expect(await f.add(A, B)).to.equal((A ^ B) & MASK128);
  });

  it("mul is commutative", async () => {
    const f = await deploy();
    expect(await f.mul(A, B)).to.equal(await f.mul(B, A));
  });

  it("has multiplicative identity and absorbing zero", async () => {
    const f = await deploy();
    expect(await f.mul(A, ONE)).to.equal(A);
    expect(await f.mul(A, 0n)).to.equal(0n);
  });

  it("mul distributes over add", async () => {
    const f = await deploy();
    const lhs = await f.mul(A, await f.add(B, C));
    const rhs = await f.add(await f.mul(A, B), await f.mul(A, C));
    expect(lhs).to.equal(rhs);
  });

  it("mul is associative", async () => {
    const f = await deploy();
    const lhs = await f.mul(await f.mul(A, B), C);
    const rhs = await f.mul(A, await f.mul(B, C));
    expect(lhs).to.equal(rhs);
  });

  it("sqr equals mul(a, a)", async () => {
    const f = await deploy();
    expect(await f.sqr(A)).to.equal(await f.mul(A, A));
  });

  it("inv(a) is the multiplicative inverse", async () => {
    const f = await deploy();
    for (const x of [A, B, C, ONE]) {
      expect(await f.mul(x, await f.inv(x))).to.equal(ONE);
    }
  });

  it("inv reverts on zero", async () => {
    const f = await deploy();
    await expect(f.inv(0n)).to.be.revertedWith("GF128: inverse of zero");
  });
});
