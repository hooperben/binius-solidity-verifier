import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐⭐⭐ Outer public vector RECONSTRUCTED FULLY ON-CHAIN — the last unbound Phase-A
// input, now bound by construction. PublicsHarness.buildPublics assembles all 2048
// entries: VK constants(383) + encodePublic(publicWords)(64) + the inner walk's
// read/sample values in exact inout-allocation order (968, via Transcript recording) +
// the 193 derived values (BitAnd extrapolation publics, l̃ Lagrange, the shift monster
// eval, rsBc·pubcheck_claim) + zero padding. Conformance: every entry must equal the
// upstream InstanceGenerator's vector (zk_wiring_eval.publics, same run as proof.bin).

const here = dirname(fileURLToPath(import.meta.url));

describe("Outer publics builder — full on-chain reconstruction", () => {
  it("all 2048 entries match the upstream InstanceGenerator vector", async function () {
    this.timeout(600000);
    const pub = JSON.parse(
      readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.public.json"), "utf8"),
    );
    const proof = readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.proof.bin"));
    const W = JSON.parse(readFileSync(resolve(here, "vectors/zk_wiring_eval.json"), "utf8"));
    const C = JSON.parse(readFileSync(resolve(here, "vectors/zk_outer_constants.json"), "utf8"));
    const D = JSON.parse(readFileSync(resolve(here, "vectors/zk_domain.json"), "utf8"));

    const names = ["shift_and_0", "shift_and_1", "shift_and_2"];
    const blobs = names.map((n) => readFileSync(resolve(here, `vectors/wiring/${n}.bin`)));
    const off: bigint[] = [0n];
    for (const b of blobs) off.push(off[off.length - 1] + BigInt(b.length));

    const { ethers } = await network.getOrCreate("default");
    const h = await ethers.deployContract("ConformanceHarness");
    const built: bigint[] = Array.from(
      await h.buildPublics(
        pub.public_words.map((x: string) => BigInt(x)),
        "0x" + proof.toString("hex"),
        C.constants.map(BigInt),
        D.extended.map(BigInt),
        "0x" + Buffer.concat(blobs).toString("hex"),
        off as unknown as [bigint, bigint, bigint, bigint],
      ),
    );
    const expected = W.publics.map(BigInt);
    expect(built.length).to.equal(2048);
    let firstBad = -1;
    for (let i = 0; i < 2048; i++) {
      if (built[i] !== expected[i]) {
        firstBad = i;
        break;
      }
    }
    expect(firstBad, `first mismatching slot: ${firstBad}`).to.equal(-1);
  });
});
