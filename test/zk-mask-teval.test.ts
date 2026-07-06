import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// Conformance: the MASK relation's transparent eval — mlecheck::libra_eval, the MLE of
// the Libra mask evaluation table:
//   teval_mask = Σ_{j<16} eq(query_j)[j] · Σ_{k≤2} eq(query_k)[k] · r_x[j]^k
// with (query_k, query_j) = point[..n_i].split_at(m_d): keccak ZK has n_i=9, m_d=2
// (determined by brute-force match against the upstream dump — iter 47), n_vars=16,
// degree=2, r_x = the variable-indexed (reversed) C1 mlecheck challenges — the SAME r_x
// the wiring MLE uses. Ground truth: the mask relation teval in zk_wiring_eval.json
// (one preimage_zk run). With wiring (precommit/private) done, only the trace rs_eq
// remains for all four Phase-A transparents.

const here = dirname(fileURLToPath(import.meta.url));
const W = JSON.parse(readFileSync(resolve(here, "vectors/zk_wiring_eval.json"), "utf8"));

const M_D = 2;

describe("ZK mask transparent eval (libra_eval) conformance", () => {
  it("on-chain libraEval reproduces the upstream mask teval", async function () {
    this.timeout(300000);
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const rel = W.relations.find((r: any) => r.oidx === 3); // mask
    const point = W.point.map(BigInt) as bigint[];
    const q = point.slice(0, rel.n_i); // 9 coords
    const teval = await h.libraEval(
      W.r_x.map(BigInt),
      q.slice(0, M_D),
      q.slice(M_D),
      16n,
      2n,
    );
    expect(teval).to.equal(BigInt(rel.teval), "mask transparent eval");
  });
});
