import { expect } from "chai";
import { network } from "hardhat";

// Known-answer tests for the Binius64 Word shift/rotate port. The end-to-end
// keccak test only exercises the variants keccak uses; this pins all eight.
// Variant codes: 0 Sll, 1 Slr, 2 Sar, 3 Rotr, 4 Sll32, 5 Srl32, 6 Sra32, 7 Rotr32.

const X = 0x0123456789abcdefn; // top bit clear (non-negative)
const Y = 0xf123456789abcdefn; // top bit set (negative for Sar; lanes negative)

describe("Word shift/rotate semantics", () => {
  async function deploy() {
    const { ethers } = await network.getOrCreate("default");
    return ethers.deployContract("WordHarness");
  }

  it("64-bit variants (amount 4)", async () => {
    const w = await deploy();
    expect(await w.shift(X, 0, 4)).to.equal(0x123456789abcdef0n); // Sll
    expect(await w.shift(X, 1, 4)).to.equal(0x00123456789abcden); // Slr
    expect(await w.shift(X, 2, 4)).to.equal(0x00123456789abcden); // Sar, positive
    expect(await w.shift(Y, 2, 4)).to.equal(0xff123456789abcden); // Sar, negative
    expect(await w.shift(X, 3, 4)).to.equal(0xf0123456789abcden); // Rotr
  });

  it("32-bit lane variants (amount 4)", async () => {
    const w = await deploy();
    expect(await w.shift(X, 4, 4)).to.equal(0x123456709abcdef0n); // Sll32
    expect(await w.shift(X, 5, 4)).to.equal(0x00123456089abcden); // Srl32
    expect(await w.shift(X, 6, 4)).to.equal(0x00123456f89abcden); // Sra32 (lo lane negative)
    expect(await w.shift(X, 7, 4)).to.equal(0x70123456f89abcden); // Rotr32
  });

  it("amount 0 is identity for every variant", async () => {
    const w = await deploy();
    for (let v = 0; v < 8; v++) {
      expect(await w.shift(Y, v, 0)).to.equal(Y, `variant ${v}`);
    }
  });

  it("Rotr reduces modulo 64; *32 lane ops mask amount with 0x1F", async () => {
    const w = await deploy();
    expect(await w.shift(Y, 3, 64)).to.equal(Y); // Rotr by 64 == identity
    expect(await w.shift(Y, 4, 0x20)).to.equal(Y); // Sll32 by 32 -> &0x1F == 0
    expect(await w.shift(Y, 7, 0x20)).to.equal(Y); // Rotr32 by 32 -> identity
  });
});
