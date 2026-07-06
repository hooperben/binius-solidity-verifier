import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// RsEq (ring-switch eq indicator over the tensor algebra B128⊗B128) — TS mirror,
// algebraic properties, AND upstream conformance: the TRACE relation's transparent
// eval (rs_eq + rsBc·pubcheckEq) is reproduced against a real preimage_zk dump.
// Inputs located in the fresh clone's sample stream by teval-match search (iter 48):
// Shift block = CHAL[54..79), RingSwitch = CHAL[79..87);
//   r_y = reverse(shift sc2) → eval_point_high = r_y[1..11], pubcheck_point = r_y[1..7];
//   rowBatch = eqTensor(r_double_prime[7]); teval = rsEq + rsBc·pubcheckEq at point[..10].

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

function transpose(a: bigint[]): bigint[] {
  const out = new Array<bigint>(128).fill(0n);
  for (let i = 0; i < 128; i++) {
    let row = a[i];
    let j = 0;
    while (row !== 0n) {
      if (row & 1n) out[j] |= 1n << BigInt(i);
      row >>= 1n;
      j++;
    }
  }
  return out;
}

function evalRsEqTs(zVals: bigint[], query: bigint[], rowBatch: bigint[]): bigint {
  let acc = new Array<bigint>(128).fill(0n);
  acc[0] = 1n;
  for (let i = 0; i < zVals.length; i++) {
    const vert = acc.map((x) => gmul(x, zVals[i]));
    let hztl = transpose(acc).map((x) => gmul(x, query[i]));
    hztl = transpose(hztl);
    acc = acc.map((x, k) => x ^ vert[k] ^ hztl[k]);
  }
  const t = transpose(acc);
  let fold = 0n;
  for (let k = 0; k < 128; k++) fold ^= gmul(t[k], rowBatch[k]);
  return fold;
}

function prng(seed: bigint): () => bigint {
  let s = seed;
  return () => {
    // xorshift-ish deterministic 128-bit stream
    s = (s * 6364136223846793005n + 1442695040888963407n) & MASK;
    s ^= s >> 67n;
    s = (s * 2862933555777941757n + 3037000493n) & MASK;
    return s;
  };
}

describe("RsEq (tensor-algebra ring-switch eq)", () => {
  it("empty point folds to rowBatch[0] (identity element)", async () => {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const rb = Array.from({ length: 128 }, (_, i) => BigInt(i) + 7n);
    expect(await h.evalRsEq([], [], rb)).to.equal(7n);
  });

  it("on-chain evalRsEq == TS mirror on random 10-coord inputs", async function () {
    this.timeout(600000);
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const r = prng(0xdeadbeefn);
    const z = Array.from({ length: 10 }, r);
    const q = Array.from({ length: 10 }, r);
    const rb = Array.from({ length: 128 }, r);
    const ts = evalRsEqTs(z, q, rb);
    expect(await h.evalRsEq(z, q, rb)).to.equal(ts);
  });

  it("horizontal scale by 1 is identity: rs_eq(z=[0], q=[1]) folds like 3-term sum", async () => {
    // acc = 1v + 0 + hor(1v, 1) = 1v + 1v·? — with h=1 the horizontal scaling is the
    // identity map, so acc = 1v + 0 + 1v = 0 ⇒ fold = 0. Pins the transpose convention.
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const rb = Array.from({ length: 128 }, (_, i) => BigInt(i * 13 + 5));
    expect(await h.evalRsEq([0n], [1n], rb)).to.equal(0n);
  });

  it("⭐ UPSTREAM: trace teval = rsEq + rsBc·pubcheckEq matches the real dump", async function () {
    this.timeout(600000);
    const here = dirname(fileURLToPath(import.meta.url));
    const W = JSON.parse(readFileSync(resolve(here, "vectors/zk_wiring_eval.json"), "utf8"));
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const g = await ethers.deployContract("GF128Harness");

    const point = W.point.map(BigInt) as bigint[];
    const q10 = point.slice(0, 10);
    const shift = W.shiftChals.map(BigInt) as bigint[];
    const rs = W.ringSwitchChals.map(BigInt) as bigint[];
    const rY = shift.slice(14, 25).reverse(); // reverse(sc2)
    const evalPtHigh = rY.slice(1, 11);
    const pubcheckPt = rY.slice(1, 7);
    const rowBatch = eqTensorTsPublic(rs.slice(0, 7));

    const rsEqVal: bigint = await h.evalRsEq(evalPtHigh, q10, rowBatch);
    const pubEqVal: bigint = await h.pubcheckEq(pubcheckPt, q10);
    const teval = (await g.mul(rs[7], pubEqVal)) ^ rsEqVal;
    const rel = W.relations.find((r: any) => r.oidx === 1); // trace
    expect(teval).to.equal(BigInt(rel.teval), "trace transparent eval vs upstream");
  });
});

function eqTensorTsPublic(point: bigint[]): bigint[] {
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
