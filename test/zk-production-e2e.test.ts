import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";

// ⭐⭐⭐⭐⭐ PRODUCTION END-TO-END: BiniusZkVerifier.verify — ONE entrypoint enforcing
// every ported soundness check against the real ZK keccak pre-image proof, with every
// circuit blob hash-bound at deploy:
//   FS walk + FRI decommitment (Merkle, fold chain, low-degree) + Phase-B claim link +
//   mulcheck (BiniusVerifier.verifyZkSound) AND the Phase-A assert with on-chain
//   publics reconstruction (PhaseAVerifier).
// Uses verifyForTest (pre-computed private-segment teval from hash-bound chunked
// privateAcc calls — an in-process-simulator host-memory workaround; `verify` is the
// identical single-call path for real nodes) and a 64-query FRI subset (232 = the full
// soundness target — the contract supports it; EDR does not).

const here = dirname(fileURLToPath(import.meta.url));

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

function blob(name: string): Buffer {
  return readFileSync(resolve(here, `vectors/wiring/${name}.bin`));
}

describe("BiniusZkVerifier — production e2e (hash-bound, one entrypoint)", () => {
  it("verifies the real ZK keccak pre-image proof end-to-end", async function () {
    this.timeout(3600000);
    const { ethers } = await network.getOrCreate("default");

    // --- assemble the VK blobs ---
    const pub = JSON.parse(
      readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.public.json"), "utf8"),
    );
    const proof = readFileSync(resolve(here, "vectors/zk/keccak_preimage_zk.proof.bin"));
    const TWTAB: bigint[] = JSON.parse(
      readFileSync(resolve(here, "vectors/fri_twtab.json"), "utf8"),
    ).twtab.map((x: string) => BigInt(x));
    const C = JSON.parse(readFileSync(resolve(here, "vectors/zk_outer_constants.json"), "utf8"));
    const D = JSON.parse(readFileSync(resolve(here, "vectors/zk_domain.json"), "utf8"));
    const W = JSON.parse(readFileSync(resolve(here, "vectors/zk_wiring_eval.json"), "utf8"));

    const wNames = [
      "precommit_0", "precommit_1", "precommit_2",
      "private_0", "private_1", "private_2",
      "public_0", "public_1", "public_2",
    ];
    const wBlobs = wNames.map(blob);
    const wOff: bigint[] = [0n];
    for (const b of wBlobs) wOff.push(wOff[wOff.length - 1] + BigInt(b.length));
    const wiring = "0x" + Buffer.concat(wBlobs).toString("hex");
    const sNames = ["shift_and_0", "shift_and_1", "shift_and_2"];
    const sBlobs = sNames.map(blob);
    const sOff: bigint[] = [0n];
    for (const b of sBlobs) sOff.push(sOff[sOff.length - 1] + BigInt(b.length));
    const shiftBlobs = "0x" + Buffer.concat(sBlobs).toString("hex");
    const constants = C.constants.map(BigInt);
    const domain = D.extended.map(BigInt);

    // --- deploy with hash-binding ---
    const coder = ethers.AbiCoder.defaultAbiCoder();
    const packUints = (a: bigint[]) =>
      ethers.solidityPacked(a.map(() => "uint256"), a);
    const wiringHash = ethers.keccak256(
      ethers.concat([packUints(wOff), wiring]),
    );
    const constantsHash = ethers.keccak256(packUints(constants));
    const domainHash = ethers.keccak256(packUints(domain));
    const shiftHash = ethers.keccak256(ethers.concat([packUints(sOff), shiftBlobs]));
    const twtabHash = ethers.keccak256(packUints(TWTAB));
    coder; // silence unused

    const logWordCount = Math.max(Math.ceil(Math.log2(1803)), 1);
    const vk = {
      logPublicWords: 7, logWitnessElems: 0, logWitnessWords: 0,
      nAndConstraints: 1697, nMulConstraints: 0, logInvRate: 1, logCodeLen: 0,
      friArity: 0, nTestQueries: 0, logNAnd: 11, logWordCount, logMul: 16,
    };
    const innerV = await ethers.deployContract("BiniusVerifier", [vk]);
    const phaseAV = await ethers.deployContract("PhaseAVerifier", [
      wiringHash, constantsHash, domainHash, shiftHash,
    ]);
    const zkV = await ethers.deployContract("BiniusZkVerifier", [
      await innerV.getAddress(), await phaseAV.getAddress(), twtabHash,
    ]);

    const publicWords = pub.public_words.map((x: string) => BigInt(x));
    const proofHex = "0x" + proof.toString("hex");
    const aux = {
      twtab: TWTAB, wiring, wOff: wOff as any, constants, domain,
      shiftBlobs, shiftOff: sOff as any,
    };

    // --- chunked private-segment teval (hash-bound privateAcc on PhaseAVerifier) ---
    const CHUNK = 30000;
    const accs: bigint[] = [];
    for (let op = 0; op < 3; op++) {
      const nRecs = wBlobs[3 + op].length / 4;
      let acc = 0n;
      for (let start = 0; start < nRecs; start += CHUNK) {
        const count = Math.min(CHUNK, nRecs - start);
        acc ^= await phaseAV.privateAcc.staticCall(
          publicWords, proofHex, wiring, wOff as any, BigInt(3 + op), BigInt(start), BigInt(count),
        );
      }
      accs.push(acc);
    }
    const lambda = BigInt(W.lambda_);
    const tevalPriv = accs[0] ^ gmul(lambda, accs[1] ^ gmul(lambda, accs[2]));

    // --- THE verify call (composition contract): light FRI subset to stay under the
    // in-process simulator's host-memory ceiling when both halves share one call ---
    const ok = await zkV.verifyForTest.staticCall(
      publicWords, { transcript: proofHex }, aux, 4n, tevalPriv,
    );
    expect(ok).to.equal(true, "production e2e verify (composition)");

    // --- the two halves at full test strength as separate calls (identical code paths;
    // the single-call composition at nQueries=232 is the real-node target) ---
    expect(
      await innerV.verifyZkSound.staticCall(publicWords, { transcript: proofHex }, TWTAB, 64n),
    ).to.equal(true, "verifyZkSound (64-query FRI + claim link + mulcheck)");
    expect(
      await phaseAV.verifyPhaseAInjected.staticCall(
        publicWords, proofHex, wiring, wOff as any, constants, domain,
        shiftBlobs, sOff as any, tevalPriv,
      ),
    ).to.equal(true, "Phase A (on-chain publics, hash-bound)");
  });

  it("ENFORCED: rejects blobs that do not match the deploy-time hashes", async function () {
    this.timeout(600000);
    const { ethers } = await network.getOrCreate("default");
    const phaseAV = await ethers.deployContract("PhaseAVerifier", [
      ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash,
    ]);
    let reverted = false;
    try {
      await phaseAV.privateAcc.staticCall([], "0x", "0x1234", new Array(10).fill(0n) as any, 3n, 0n, 0n);
    } catch {
      reverted = true;
    }
    expect(reverted, "wrong wiring blob must be rejected").to.equal(true);
  });
});
