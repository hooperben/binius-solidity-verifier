import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { network } from "hardhat";

// Deploys the production Binius64 ZK verifier stack:
//   BiniusVerifier (vk) → PhaseAVerifier (blob hashes) → BiniusZkVerifier (composition)
// computing every deploy-time keccak256 commitment from the circuit blobs in
// test/vectors. Network selection: `npx hardhat run scripts/deploy-zk-verifier.ts`
// uses the in-process simulator (smoke test); pass `--network custom` (RPC_URL/.env)
// for a live deployment.
//
// After deploy, call:
//   zk.verify(publicWords, {transcript: proofHex}, aux, 232)   // full strength
// with `aux` = the same blobs passed here (they are calldata, hash-checked on-chain).

const here = dirname(fileURLToPath(import.meta.url));
const vec = (p: string) => resolve(here, "../test/vectors", p);

async function main() {
  const { ethers } = await network.getOrCreate("default");

  // --- circuit blobs (deploy-time commitments) ---
  const TWTAB: bigint[] = JSON.parse(readFileSync(vec("fri_twtab.json"), "utf8"))
    .twtab.map((x: string) => BigInt(x));
  const constants: bigint[] = JSON.parse(
    readFileSync(vec("zk_outer_constants.json"), "utf8"),
  ).constants.map(BigInt);
  const domain: bigint[] = JSON.parse(readFileSync(vec("zk_domain.json"), "utf8"))
    .extended.map(BigInt);
  const wNames = [
    "precommit_0", "precommit_1", "precommit_2",
    "private_0", "private_1", "private_2",
    "public_0", "public_1", "public_2",
  ];
  const wBlobs = wNames.map((n) => readFileSync(vec(`wiring/${n}.bin`)));
  const wOff: bigint[] = [0n];
  for (const b of wBlobs) wOff.push(wOff[wOff.length - 1] + BigInt(b.length));
  const wiring = "0x" + Buffer.concat(wBlobs).toString("hex");
  const sNames = ["shift_and_0", "shift_and_1", "shift_and_2"];
  const sBlobs = sNames.map((n) => readFileSync(vec(`wiring/${n}.bin`)));
  const sOff: bigint[] = [0n];
  for (const b of sBlobs) sOff.push(sOff[sOff.length - 1] + BigInt(b.length));
  const shiftBlobs = "0x" + Buffer.concat(sBlobs).toString("hex");

  const packUints = (a: bigint[]) => ethers.solidityPacked(a.map(() => "uint256"), a);
  const wiringHash = ethers.keccak256(ethers.concat([packUints(wOff), wiring]));
  const constantsHash = ethers.keccak256(packUints(constants));
  const domainHash = ethers.keccak256(packUints(domain));
  const shiftHash = ethers.keccak256(ethers.concat([packUints(sOff), shiftBlobs]));
  const twtabHash = ethers.keccak256(packUints(TWTAB));

  // --- the keccak pre-image circuit VK ---
  const logWordCount = Math.max(Math.ceil(Math.log2(1803)), 1);
  const vk = {
    logPublicWords: 7, logWitnessElems: 0, logWitnessWords: 0,
    nAndConstraints: 1697, nMulConstraints: 0, logInvRate: 1, logCodeLen: 0,
    friArity: 0, nTestQueries: 0, logNAnd: 11, logWordCount, logMul: 16,
  };

  const inner = await ethers.deployContract("BiniusVerifier", [vk]);
  const phaseA = await ethers.deployContract("PhaseAVerifier", [
    wiringHash, constantsHash, domainHash, shiftHash,
  ]);
  const zk = await ethers.deployContract("BiniusZkVerifier", [
    await inner.getAddress(), await phaseA.getAddress(), twtabHash,
  ]);

  console.log("BiniusVerifier :", await inner.getAddress());
  console.log("PhaseAVerifier :", await phaseA.getAddress());
  console.log("BiniusZkVerifier (entrypoint):", await zk.getAddress());
  console.log("twtabHash      :", twtabHash);
  console.log("wiringHash     :", wiringHash);
  console.log("constantsHash  :", constantsHash);
  console.log("domainHash     :", domainHash);
  console.log("shiftHash      :", shiftHash);
}

main().then(
  () => process.exit(0),
  (e) => {
    console.error(e);
    process.exit(1);
  },
);
