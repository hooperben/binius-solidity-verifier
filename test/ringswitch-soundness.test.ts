import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// S-RingSwitch (soundness): the ring-switch consistency check on the REAL proof.
// evaluation_claim (= Shift witness_eval) must equal MLE(s_hat_v, eval_point_low).
// The read values live at fixed proof offsets, so we extract them directly (the
// FS-correct consumption is validated separately) and check just the assert math.

function leU128(bytes: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 0; i < 16; i++) v |= BigInt(bytes[off + i]) << BigInt(8 * i);
  return v;
}

describe("RingSwitch soundness check (S-RingSwitch)", () => {
  it("witness_eval == MLE(s_hat_v, eval_point_low) on the real proof", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const nz = JSON.parse(readFileSync(resolve(here, "vectors/nonzk.json"), "utf8"));
    const cj = JSON.parse(
      readFileSync(resolve(here, "vectors/nonzk_challenges.json"), "utf8"),
    );
    const ch = cj.challenges.map((x: string) => BigInt(x));
    const proof = Uint8Array.from(Buffer.from(nz.proof_hex, "hex"));

    const logNAnd = 11;
    const logWordCount = Math.max(Math.ceil(Math.log2(nz.layout.committed_total_len)), 1);

    // Cursor arithmetic (16 bytes/scalar): root(32) + IntMul(616) + BitAnd + Shift.
    const intmulReads = 616;
    const bitandReads = 64 + 2 * logNAnd + 3;
    const shiftReads = 2 * 12 + 2 * logWordCount + 1; // last read = witness_eval
    const afterShift = 32 + (intmulReads + bitandReads + shiftReads) * 16;
    const witnessEval = leU128(proof, afterShift - 16); // shift's recv_one(witness_eval)
    const sHat: bigint[] = [];
    for (let i = 0; i < 128; i++) sHat.push(leU128(proof, afterShift + i * 16));

    // Shift challenges in the log: [48]=bitand_lambda,[49]=intmul_lambda,
    // [50..62]=1st sumcheck (12), [62..73]=2nd sumcheck (11).
    const firstSc = ch.slice(50, 62);
    const secondSc = ch.slice(62, 73);
    // eval_point_low = r_j (= reverse(firstSc)[0..6]) ++ r_y[0] (= reverse(secondSc)[0]).
    const ptLow: bigint[] = [];
    for (let i = 0; i < 6; i++) ptLow.push(firstSc[11 - i]);
    ptLow.push(secondSc[10]);

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("MultilinearHarness");
    const computed = await h.eval(sHat, ptLow);

    expect(computed).to.equal(witnessEval);
  });
});
