import { expect } from "chai";
import { network } from "hardhat";

describe("Counter", () => {
  it("starts at zero and increments", async () => {
    const { ethers } = await network.getOrCreate("default");
    const counter = await ethers.deployContract("Counter");

    expect(await counter.count()).to.equal(0n);

    await counter.increment();
    expect(await counter.count()).to.equal(1n);

    await counter.incrementBy(5n);
    expect(await counter.count()).to.equal(6n);
  });

  it("rejects incrementBy(0)", async () => {
    const { ethers } = await network.getOrCreate("default");
    const counter = await ethers.deployContract("Counter");

    await expect(counter.incrementBy(0n)).to.be.revertedWith("by must be > 0");
  });
});
