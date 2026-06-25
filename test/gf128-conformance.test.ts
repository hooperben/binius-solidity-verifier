import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// Byte-exact conformance of GF128.sol against upstream BinaryField128bGhash (B128).
// Vector dumped by binius64 examples/gf128_dump.rs. Confirms the field
// representation (natural basis, bit i = coeff of X^i) and GHASH reduction match,
// which the sumcheck/ring-switch phases (C–G) depend on.

describe("GF128 conformance vs BinaryField128bGhash (B128)", () => {
  it("mul / sqr / inv match the Rust reference", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const j = JSON.parse(readFileSync(resolve(here, "vectors/gf128.json"), "utf8"));
    const a = BigInt(j.a);
    const b = BigInt(j.b);
    const c = BigInt(j.c);

    const { ethers } = await network.getOrCreate("default");
    const f = await ethers.deployContract("GF128Harness");

    expect(BigInt(j.one)).to.equal(1n); // field identity is raw 1 (X^0)
    expect(await f.mul(2n, 2n)).to.equal(BigInt(j.two_sq)); // X·X = X^2 = 4
    expect(await f.mul(a, 1n)).to.equal(a); // identity
    expect(await f.mul(a, b)).to.equal(BigInt(j.ab), "a*b");
    expect(await f.mul(a, c)).to.equal(BigInt(j.ac), "a*c");
    expect(await f.sqr(a)).to.equal(BigInt(j.a2), "a^2");
    expect(await f.inv(a)).to.equal(BigInt(j.inv_a), "a^-1");
  });
});
