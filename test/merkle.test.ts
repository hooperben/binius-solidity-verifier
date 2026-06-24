import { expect } from "chai";
import { ethers as ethersLib } from "ethers";
import { network } from "hardhat";

describe("MerkleVerify", () => {
  async function deploy() {
    const { ethers } = await network.getOrCreate("default");
    return ethers.deployContract("MerkleVerifyHarness");
  }

  it("CUSTOM_IV is sha256('BINIUS SHA-256 COMPRESS')", async () => {
    const m = await deploy();
    expect(await m.customIv()).to.equal(
      ethersLib.sha256(ethersLib.toUtf8Bytes("BINIUS SHA-256 COMPRESS")),
    );
  });

  it("verifies inclusion paths in a 4-leaf tree and rejects tampering", async () => {
    const m = await deploy();

    // Leaves: hash four distinct payloads.
    const leaves: string[] = [];
    for (let i = 0; i < 4; i++) {
      leaves.push(await m.hashLeaf(ethersLib.toUtf8Bytes(`leaf-${i}`)));
    }

    // Build the tree with the custom-IV inner-node compression.
    const n01 = await m.hashInner(leaves[0], leaves[1]);
    const n23 = await m.hashInner(leaves[2], leaves[3]);
    const root = await m.hashInner(n01, n23);

    // Each leaf's bottom-up sibling path verifies against the root.
    expect(await m.verifyPath(leaves[0], 0, [leaves[1], n23], root)).to.equal(true);
    expect(await m.verifyPath(leaves[1], 1, [leaves[0], n23], root)).to.equal(true);
    expect(await m.verifyPath(leaves[2], 2, [leaves[3], n01], root)).to.equal(true);
    expect(await m.verifyPath(leaves[3], 3, [leaves[2], n01], root)).to.equal(true);

    // Wrong index and wrong root are rejected.
    expect(await m.verifyPath(leaves[0], 1, [leaves[1], n23], root)).to.equal(false);
    expect(await m.verifyPath(leaves[0], 0, [leaves[1], n23], leaves[3])).to.equal(false);
  });
});
