import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// C0 conformance: Sumcheck.sol round reductions vs the real upstream
// RoundProof::recover + RoundCoeffs::evaluate (sumcheck and mlecheck). Vector
// from binius64 examples/sumcheck_dump.rs. This is the reusable engine for C–F.

describe("Sumcheck/mlecheck round reduction conformance (C0)", () => {
  it("plain sumcheck reductions match", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const j = JSON.parse(readFileSync(resolve(here, "vectors/sumcheck.json"), "utf8"));

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("SumcheckHarness");

    let sum = BigInt(j.sc_init);
    expect(sum).to.equal(BigInt(j.sc_sums[0]));
    for (let r = 0; r < j.sc_recv.length; r++) {
      const recv = j.sc_recv[r].map((x: string) => BigInt(x));
      sum = await h.reduce(sum, recv, BigInt(j.sc_ch[r]));
      expect(sum).to.equal(BigInt(j.sc_sums[r + 1]), `sumcheck round ${r}`);
    }
  });

  it("mlecheck reductions match", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const j = JSON.parse(readFileSync(resolve(here, "vectors/sumcheck.json"), "utf8"));

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("SumcheckHarness");

    let evalv = BigInt(j.mc_init);
    expect(evalv).to.equal(BigInt(j.mc_evals[0]));
    for (let r = 0; r < j.mc_recv.length; r++) {
      const recv = j.mc_recv[r].map((x: string) => BigInt(x));
      evalv = await h.reduceMle(evalv, BigInt(j.mc_alpha[r]), recv, BigInt(j.mc_ch[r]));
      expect(evalv).to.equal(BigInt(j.mc_evals[r + 1]), `mlecheck round ${r}`);
    }
  });
});
