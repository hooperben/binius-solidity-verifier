import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐ Monster-eval conformance (the last derived-public port): shift::check_eval's
// public value — the MLE of the inner circuit's shifted-operand wiring at public
// challenges. Validates (a) evaluate_h_op (the 8 shift-selector evals: σ/σ′/σᵀ/φ
// recursive builders + l̃ inner products, 64- and 32-bit variants) and (b) the full
// monster: sparse 8×64 grid over the 13,913 BitAnd operand refs (λ-power batched),
// per-shift MLE fold at r_s, combined with hOp. Ground truth: zk_monster.json
// (one preimage_zk run, BINIUS_LOG_MONSTER); operand blobs are circuit constants.
// IntMul side is empty for this circuit ⇒ monster == bitand_part.

const here = dirname(fileURLToPath(import.meta.url));
const M = JSON.parse(readFileSync(resolve(here, "vectors/zk_monster.json"), "utf8"));
const D = JSON.parse(readFileSync(resolve(here, "vectors/zk_domain.json"), "utf8"));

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
function ginv(a: bigint): bigint {
  let res = 1n;
  let acc = a;
  for (let i = 0; i < 127; i++) {
    acc = gmul(acc, acc);
    res = gmul(res, acc);
  }
  return res;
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
function lagrange(dom: bigint[], z: bigint): bigint[] {
  const n = dom.length;
  let prod = 1n;
  for (let i = 1; i < n; i++) prod = gmul(prod, dom[i]);
  const w = ginv(prod);
  const pre = new Array<bigint>(n).fill(1n);
  for (let i = 1; i < n; i++) pre[i] = gmul(pre[i - 1], z ^ dom[i - 1]);
  const suf = new Array<bigint>(n).fill(1n);
  for (let i = n - 2; i >= 0; i--) suf[i] = gmul(suf[i + 1], z ^ dom[i + 1]);
  return pre.map((p, i) => gmul(gmul(p, suf[i]), w));
}

describe("Monster eval conformance (shift check_eval public value)", () => {
  async function setup() {
    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const dom64 = (D.extended as string[]).slice(0, 64).map(BigInt);
    const lTilde = lagrange(dom64, BigInt(M.r_zhat));
    return { h, lTilde };
  }

  it("evaluate_h_op reproduces the 8 upstream shift-selector evals", async function () {
    this.timeout(300000);
    const { h, lTilde } = await setup();
    const got: bigint[] = Array.from(
      await h.hOp(lTilde, M.r_j.map(BigInt), M.r_s.map(BigInt)),
    );
    for (let i = 0; i < 8; i++) {
      expect(got[i]).to.equal(BigInt(M.hOp[i]), `hOp[${i}]`);
    }
  });

  it("full monster eval matches upstream (13913-ref sparse grid + folds)", async function () {
    this.timeout(600000);
    const { h, lTilde } = await setup();
    const names = ["shift_and_0", "shift_and_1", "shift_and_2"];
    const blobs = names.map((n) => readFileSync(resolve(here, `vectors/wiring/${n}.bin`)));
    const off: bigint[] = [0n];
    for (const b of blobs) off.push(off[off.length - 1] + BigInt(b.length));
    const rxpT = eqTensorTs(M.bitandRxp.map(BigInt));
    const ryT = eqTensorTs(M.r_y.map(BigInt));
    const got = await h.monster(
      "0x" + Buffer.concat(blobs).toString("hex"),
      off as unknown as [bigint, bigint, bigint, bigint],
      BigInt(M.bitandLambda),
      lTilde,
      M.r_j.map(BigInt),
      M.r_s.map(BigInt),
      rxpT,
      ryT,
    );
    expect(got).to.equal(BigInt(M.monster), "monster eval");
  });
});
