import { expect } from "chai";
import { network } from "hardhat";

// Conformance: the codeword claim_0 arithmetic (start of the FRI claim chain).
// Each oracle's Merkle-verified coset tensor-folds at its challenge (extrapolateLine);
// the 4 folded values combine by the outer-challenge eq tensor:
//   combined = Σ_i folded_i · eqTensor(outerChallenges)[i].
// Vectors from a real keccak --zk verify (BINIUS_LOG_CLAIM). folded_i are the upstream
// per-oracle folded values (CLAIM_ORACLE); tensor + combined are the upstream results.

const OUTER: [bigint, bigint] = [
  0xa0e0eb1c772cfe676f66ed5e8511c17bn,
  0xc6b4271522c080890cc439ad2e484e90n,
];
const TENSOR = [
  0xc023ceddaaf6ef9a4b39f3dbabd1ad6cn,
  0x0697e9c888366f1347fdca768599e3fdn,
  0x60c325c1ddda11fd245f1e852ec06c16n,
  0xa67702d4ff1a9174289b272800882286n,
];
// oracle 0, query 0 coset + its fold challenge (validates extrapolateLine on real data)
const O0_COSET: [bigint, bigint] = [0x895c20c389716400f6c4d1b9bec3c034n, 0xcc28e3e18465ce72839dd43d2a0bf70fn];
const O0_CHAL = 0x34f6fba2ffa98a4942184dfcd8b7c103n;
const FOLDED = [
  0x0671678c0607df87bda96ded7fa2e3adn,
  0x8ca7c1a9b3873becbf58780e1dc2a26dn,
  0xb5a05b420a5cea7c058b2354094eaa30n,
  0xf89e0d4c9941dcd8b13c42a1face244dn,
];
const COMBINED = 0x42f82ab221dfc48eba8290b91db9ff83n;

describe("Codeword claim_0 conformance (FRI claim chain start)", () => {
  it("per-oracle tensor fold (extrapolateLine) matches upstream", async () => {
    const { ethers } = await network.getOrCreate("default");
    const g = await ethers.deployContract("GF128Harness");
    expect(await g.extrapolateLine(O0_COSET[0], O0_COSET[1], O0_CHAL)).to.equal(FOLDED[0]);
  });

  it("eq tensor of the outer challenges matches upstream", async () => {
    const { ethers } = await network.getOrCreate("default");
    const g = await ethers.deployContract("GF128Harness");
    const one = 1n;
    const a0 = await g.add(one, OUTER[0]);
    const a1 = await g.add(one, OUTER[1]);
    expect(await g.mul(a0, a1)).to.equal(TENSOR[0]);
    expect(await g.mul(OUTER[0], a1)).to.equal(TENSOR[1]);
    expect(await g.mul(a0, OUTER[1])).to.equal(TENSOR[2]);
    expect(await g.mul(OUTER[0], OUTER[1])).to.equal(TENSOR[3]);
  });

  it("combined claim = Σ folded_i · tensor_i matches upstream", async () => {
    const { ethers } = await network.getOrCreate("default");
    const g = await ethers.deployContract("GF128Harness");
    let acc = 0n;
    for (let i = 0; i < 4; i++) acc = await g.add(acc, await g.mul(FOLDED[i], TENSOR[i]));
    expect(acc).to.equal(COMBINED);
  });
});
