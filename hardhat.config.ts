import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";

import hardhatToolboxMochaEthersPlugin from "@nomicfoundation/hardhat-toolbox-mocha-ethers";
import { defineConfig } from "hardhat/config";

// Load a local .env if present (used only for live-network deploys; the
// default in-process Hardhat network needs no env vars).
const here = dirname(fileURLToPath(import.meta.url));
const localEnv = resolve(here, ".env");
if (existsSync(localEnv)) dotenv.config({ path: localEnv });

// Single RPC URL + mnemonic drive any live networks. Both fall back to
// empty so the config still loads with no env set — the in-process
// network keeps working for `compile` and `test`.
const RPC_URL = process.env.RPC_URL ?? "";
const MNEMONIC = process.env.MNEMONIC ?? "";
const accounts = MNEMONIC ? { mnemonic: MNEMONIC } : [];

export default defineConfig({
  plugins: [hardhatToolboxMochaEthersPlugin],

  solidity: {
    version: "0.8.28",
    settings: {
      // viaIR is required by the SHA-256 compression core (libraries/SHA256.sol):
      // its 64-round loop holds more than 16 live stack slots otherwise.
      viaIR: true,
      optimizer: { enabled: true, runs: 100 },
    },
  },

  // Opt-in live network — only registered when RPC_URL is set in .env.
  // The default in-process Hardhat network handles `compile` and `test`.
  networks: RPC_URL
    ? {
        custom: {
          type: "http",
          url: RPC_URL,
          accounts,
        },
      }
    : {},
});
