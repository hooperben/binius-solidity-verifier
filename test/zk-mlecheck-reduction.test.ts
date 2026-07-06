import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// Conformance: the combined-ZK-FRI Phase-B mlecheck sumcheck reduction. `final_sumcheck_value`
// is produced by threading 16 degree-1 MLE-check rounds from the initial claim s' (eval_claim):
//   sum ← reduceMle(sum, alpha = eval_point[15-round], recv = [coeff], challenge)
// and the ZK verifier's final soundness link (basefold_channel.rs:272) asserts
//   final_sumcheck_value == final_fri_value
// where final_fri_value is the FRI terminal fold value (already validated in
// fri-terminal-fold + zk-fri-query-subset). This test validates the reduction machinery
// (Sumcheck.reduceMle) reproduces every intermediate + the final value, and that the
// link holds. Vectors: one keccak --zk run (BINIUS_LOG_MLE).

const here = dirname(fileURLToPath(import.meta.url));
const M = JSON.parse(readFileSync(resolve(here, "vectors/zk_mlecheck.json"), "utf8"));

describe("ZK combined-FRI Phase-B mlecheck reduction conformance", () => {
  it("reduceMle threads all 16 rounds to final_sumcheck_value", async () => {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("SumcheckHarness");
    let sum = BigInt(M.evalClaim);
    for (let i = 0; i < M.rounds.length; i++) {
      const r = M.rounds[i];
      sum = await h.reduceMle(sum, BigInt(r.alpha), [BigInt(r.coeff)], BigInt(r.chal));
      expect(sum).to.equal(BigInt(r.sum), `round ${i} reduced sum`);
    }
    expect(sum).to.equal(BigInt(M.finalSumcheckValue), "final_sumcheck_value");
  });

  it("the ZK soundness link holds: final_sumcheck_value == final_fri_value", () => {
    expect(BigInt(M.finalSumcheckValue)).to.equal(BigInt(M.finalFriValue));
  });
});
