import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// Soundness primitive: multilinear-extension evaluation (evaluate_inplace_scalars).
// Validated vs the real binius_math function (mle_dump.rs). Used by RingSwitch /
// IntMul phase-1 / FRI transparent soundness checks.

describe("Multilinear eval conformance (soundness primitive)", () => {
  it("matches binius_math evaluate_inplace_scalars", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const j = JSON.parse(readFileSync(resolve(here, "vectors/mle.json"), "utf8"));

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("MultilinearHarness");

    const big = (xs: string[]) => xs.map((x) => BigInt(x));

    expect(await h.eval(big(j.e1), big(j.p1))).to.equal(BigInt(j.r1), "k=3");
    expect(await h.eval(big(j.e2), big(j.p2))).to.equal(BigInt(j.r2), "k=2");
    expect(await h.eval(big(j.e3), big(j.p3))).to.equal(BigInt(j.r3), "k=0");
  });
});
