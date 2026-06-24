import { expect } from "chai";
import { ethers as ethersLib } from "ethers";
import { network } from "hardhat";

// Standard SHA-256 initial hash value H(0).
const STD_IV =
  "0x6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19";

// Pad a ≤55-byte message into a single 64-byte SHA-256 block, returning the two
// 32-byte halves the compression core consumes.
function padBlock(msg: Uint8Array): { w0: string; w1: string } {
  if (msg.length > 55) throw new Error("message must fit in one padded block");
  const block = new Uint8Array(64);
  block.set(msg, 0);
  block[msg.length] = 0x80;
  new DataView(block.buffer).setBigUint64(56, BigInt(msg.length) * 8n, false);
  return {
    w0: ethersLib.hexlify(block.slice(0, 32)),
    w1: ethersLib.hexlify(block.slice(32, 64)),
  };
}

describe("SHA256 compression core", () => {
  async function deploy() {
    const { ethers } = await network.getOrCreate("default");
    return ethers.deployContract("SHA256Harness");
  }

  it("exposes the standard IV", async () => {
    const h = await deploy();
    expect(await h.stdIv()).to.equal(STD_IV);
  });

  // compress(STD_IV, paddedBlock) must reproduce the EVM sha256 precompile for
  // any single-block message — the self-contained conformance check for the core.
  it("matches the sha256 precompile for single-block messages", async () => {
    const h = await deploy();
    const messages = [
      new Uint8Array([]), // ""
      new Uint8Array([0x61, 0x62, 0x63]), // "abc"
      ethersLib.getBytes(
        "0x" + "deadbeef".repeat(10), // 40 bytes
      ),
      ethersLib.toUtf8Bytes("a".repeat(55)), // max single-block length
    ];

    for (const msg of messages) {
      const { w0, w1 } = padBlock(msg);
      const got = await h.compress(STD_IV, w0, w1);
      const want = ethersLib.sha256(msg);
      expect(got).to.equal(want, `sha256 mismatch for ${ethersLib.hexlify(msg)}`);
    }
  });

  it("known-answer: sha256('abc')", async () => {
    const h = await deploy();
    const { w0, w1 } = padBlock(new Uint8Array([0x61, 0x62, 0x63]));
    expect(await h.compress(STD_IV, w0, w1)).to.equal(
      "0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
});
