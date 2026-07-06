import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐ Wiring-MLE conformance (the Phase-A transparent evals — the last algebraic rock).
// Validates WiringMle against a real preimage_zk run (test/vectors/zk_wiring_eval.json,
// same circuit as the test proof):
//   teval_precommit = Σ_op λ^op · Σ_{(ci,wi)∈refs} rxTensor[ci]·ryTensor[wi]
// with rxTensor = eq(r_x) (2^16, TS-built — TS mul cross-checked vs upstream products,
// on-chain eqTensor cross-checked vs TS on the 2^11 case) and ryTensor = eq(point[..11]).
// Wiring blobs: test/vectors/wiring/{seg}_{op}.bin (circuit constants, iter 45).
// r_x = reversed C1 mlecheck samples; λ = the C1 lambda sample — both FS-derived.

const here = dirname(fileURLToPath(import.meta.url));
const W = JSON.parse(readFileSync(resolve(here, "vectors/zk_wiring_eval.json"), "utf8"));

const MASK = (1n << 128n) - 1n;
function gmul(a: bigint, b: bigint): bigint {
  let r = 0n;
  for (let i = 0; i < 128; i++) {
    if (b & 1n) r ^= a;
    b >>= 1n;
    const hi = a >> 127n;
    a = (a << 1n) & MASK;
    if (hi) a ^= 0x87n;
  }
  return r;
}

function eqTensorTs(point: bigint[]): bigint[] {
  const t = new Array<bigint>(1 << point.length).fill(0n);
  t[0] = 1n;
  let size = 1;
  for (const c of point) {
    for (let k = 0; k < size; k++) {
      const hi = gmul(t[k], c);
      t[size + k] = hi;
      t[k] ^= hi;
    }
    size <<= 1;
  }
  return t;
}

const rX = W.r_x.map(BigInt) as bigint[];
const lambda = BigInt(W.lambda_);
const point = W.point.map(BigInt) as bigint[];
const relPrecommit = W.relations.find((r: any) => r.oidx === 0);

function blob(name: string): string {
  return "0x" + readFileSync(resolve(here, `vectors/wiring/${name}.bin`)).toString("hex");
}

describe("Spartan wiring-MLE conformance (Phase-A transparent eval)", () => {
  it("TS GF128 mul matches upstream products (claim0 tensor)", () => {
    // From test/claim0.test.ts upstream vectors: tensor[3] = outer0·outer1.
    const o0 = 0xa0e0eb1c772cfe676f66ed5e8511c17bn;
    const o1 = 0xc6b4271522c080890cc439ad2e484e90n;
    expect(gmul(o0, o1)).to.equal(0xa67702d4ff1a9174289b272800882286n);
  });

  it("on-chain eqTensor == TS eqTensor (2^11 ry tensor)", async function () {
    this.timeout(300000);
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const ryPoint = point.slice(0, relPrecommit.n_i); // n_i = 11
    const onchain: bigint[] = await h.eqTensor(ryPoint);
    const ts = eqTensorTs(ryPoint);
    expect(onchain.length).to.equal(ts.length);
    for (let i = 0; i < ts.length; i += 97) expect(onchain[i]).to.equal(ts[i], `entry ${i}`);
    expect(onchain[ts.length - 1]).to.equal(ts[ts.length - 1]);
  });

  it("evalSegment(precommit) reproduces the upstream transparent eval", async function () {
    this.timeout(600000);
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const rx = eqTensorTs(rX); // 2^16 — TS-built (on-chain build is the gas-opt phase)
    const ry = eqTensorTs(point.slice(0, relPrecommit.n_i));
    const teval = await h.evalSegment(
      blob("precommit_0"),
      blob("precommit_1"),
      blob("precommit_2"),
      lambda,
      rx,
      ry,
    );
    expect(teval).to.equal(BigInt(relPrecommit.teval), "precommit transparent eval");
  });
});
