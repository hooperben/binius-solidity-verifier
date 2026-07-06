import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { network } from "hardhat";

// THE FULL-STRENGTH RUN: deploys the production stack against a real node (anvil)
// and executes BiniusZkVerifier.verify with nQueries = 232 — the complete soundness
// target — in a single call, plus the single-call Phase-A path. Run with:
//   anvil --gas-limit 2000000000000 &
//   RPC_URL=http://127.0.0.1:8545 MNEMONIC="test test test test test test test test test test test junk" \
//     npx hardhat run scripts/full-strength-verify.ts --network custom

const here = dirname(fileURLToPath(import.meta.url));
const vec = (p: string) => resolve(here, "../test/vectors", p);

async function main() {
  const conn = await network.connect("custom");
  const ethers = (conn as any).ethers;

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

  const logWordCount = Math.max(Math.ceil(Math.log2(1803)), 1);
  const vk = {
    logPublicWords: 7, logWitnessElems: 0, logWitnessWords: 0,
    nAndConstraints: 1697, nMulConstraints: 0, logInvRate: 1, logCodeLen: 0,
    friArity: 0, nTestQueries: 0, logNAnd: 11, logWordCount, logMul: 16,
  };
  console.log("deploying...");
  const inner = await ethers.deployContract("BiniusVerifier", [vk]);
  await inner.waitForDeployment();
  const phaseA = await ethers.deployContract("PhaseAVerifier", [
    wiringHash, constantsHash, domainHash, shiftHash,
  ]);
  await phaseA.waitForDeployment();
  const zk = await ethers.deployContract("BiniusZkVerifier", [
    await inner.getAddress(), await phaseA.getAddress(), twtabHash,
  ]);
  await zk.waitForDeployment();
  console.log("deployed. entrypoint:", await zk.getAddress());

  const pub = JSON.parse(readFileSync(vec("zk/keccak_preimage_zk.public.json"), "utf8"));
  const proof = readFileSync(vec("zk/keccak_preimage_zk.proof.bin"));
  const publicWords = pub.public_words.map((x: string) => BigInt(x));
  const proofHex = "0x" + proof.toString("hex");
  const aux = {
    twtab: TWTAB, wiring, wOff: wOff as any, constants, domain,
    shiftBlobs, shiftOff: sOff as any,
  };

  console.log("running verify(nQueries=232) — full soundness strength, single call...");
  const t0 = Date.now();
  const ok = await zk.verify.staticCall(
    publicWords, { transcript: proofHex }, aux, 232n,
    { gasLimit: 2_000_000_000_000n },
  );
  console.log(`verify(232) => ${ok} in ${((Date.now() - t0) / 1000).toFixed(1)}s`);

  console.log("estimating gas for the full call...");
  const g = await zk.verify.estimateGas(
    publicWords, { transcript: proofHex }, aux, 232n,
    { gasLimit: 2_000_000_000_000n },
  );
  console.log(`verify(232) gas: ${g.toLocaleString()}`);
}

main().then(
  () => process.exit(0),
  (e) => {
    console.error(e);
    process.exit(1);
  },
);
