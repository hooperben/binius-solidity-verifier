import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// Conformance: the combined-ZK-FRI Phase-A assert (basefold_channel.rs:235) —
// the OTHER direct ZK soundness check besides the Phase-B claim link:
//   sumcheck_reduced_eval == evaluate_univariate(contributions, batch_coeff)
//   where contribution_i = α_i · transparent_eval_i · pad_eq_i.
// This test validates every arithmetic piece against a real run's dump
// (BINIUS_LOG_PHASEA):
//   (a) ZK masking: sum_prime_i = extrapolateLine(claim_i, σ_i, γ) — the blinding that
//       makes the inner claims maskable (relation order [trace, precommit, private, mask]);
//   (b) contribution_i = α_i·teval_i·padEq_i;
//   (c) Horner batching: Σ contribution_i·bc^i == reduced_eval (the assert itself).
// What is NOT yet reproducible on-chain: teval_i (the wiring-MLE transparent evals) and
// the private claim (needs public_eval) — the remaining port work.

const here = dirname(fileURLToPath(import.meta.url));
const P = JSON.parse(readFileSync(resolve(here, "vectors/zk_phasea.json"), "utf8"));

const b = (x: string) => BigInt(x);

describe("ZK combined-FRI Phase-A assert conformance", () => {
  async function harness() {
    const { ethers } = await network.getOrCreate("default");
    return ethers.deployContract("GF128Harness");
  }

  it("ZK masking: sum_prime_i = extrapolateLine(claim_i, sigma_i, gamma)", async () => {
    const g = await harness();
    for (let i = 0; i < 4; i++) {
      expect(
        await g.extrapolateLine(b(P.claims[i]), b(P.sigmas[i]), b(P.gamma)),
      ).to.equal(b(P.sumPrimes[i]), `relation ${i} masked claim`);
    }
  });

  it("contribution_i = alpha_i * teval_i * padEq_i", async () => {
    const g = await harness();
    for (let i = 0; i < 4; i++) {
      const prod = await g.mul(
        await g.mul(b(P.alphas_relOrder[i]), b(P.tevals[i])),
        b(P.padEqs[i]),
      );
      expect(prod).to.equal(b(P.contributions[i]), `relation ${i} contribution`);
    }
  });

  it("the Phase-A assert holds: Horner(contributions, bc) == reduced_eval", async () => {
    const g = await harness();
    // evaluate_univariate = Horner, highest coefficient first.
    let acc = b(P.contributions[3]);
    for (let i = 2; i >= 0; i--) {
      acc = await g.add(await g.mul(acc, b(P.batchCoeff)), b(P.contributions[i]));
    }
    expect(acc).to.equal(b(P.expected), "expected (RHS)");
    expect(acc).to.equal(b(P.reducedEval), "== sumcheck_reduced_eval (the assert)");
  });
});
