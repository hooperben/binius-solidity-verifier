# binius-solidity-verifier

**A production-shape EVM verifier for Binius64 zero-knowledge proofs.**
`BiniusZkVerifier.verify(...)` verifies a real ~387 KB **ZK keccak256 pre-image
proof** end-to-end on the EVM: it proves *"I know a message whose keccak256 equals
this digest"* while the message stays completely hidden. Every soundness check is
enforced on-chain and every circuit constant is hash-bound at deploy.

- **[`docs/SOUNDNESS.md`](docs/SOUNDNESS.md)** — what `verify` enforces, what binds
  it, and the residual assumptions. Read this first.
- **[`PORT_PROGRESS.md`](PORT_PROGRESS.md)** — the complete build log (66 iterations
  of conformance-driven porting against the upstream Rust verifier).
- **[`VERIFIER_PLAN.md`](VERIFIER_PLAN.md)** — the original design document.

## The verifier (three contracts, one entrypoint)

| Contract | Role | Deployed size |
|---|---|---|
| `BiniusZkVerifier` | **The entrypoint.** Composition + twiddle-table hash-binding | 2.4 KB |
| `BiniusVerifier` | Fiat–Shamir walk (157 challenges) · FRI decommitment (Merkle binding + fold chain + terminal low-degree) · Phase-B claim link · mulcheck assert | 19.5 KB |
| `PhaseAVerifier` | Phase-A batched-opening assert with the 2048-entry outer public vector **reconstructed on-chain**; keccak256-binds all circuit blobs | 19.9 KB |

A `true` return means: *the proof is valid under the deploy-committed circuit for
the given public inputs.* Every input to every check is deploy-bound VK data, the
public input, or Fiat–Shamir-derived — there is no unbound calldata in the
soundness path. Single-bit corruption anywhere in the proof, or a wrong digest, is
rejected (`test/zk-tamper-matrix.test.ts`).

**Full-strength verified on a real node**: `verify(nQueries = 232)` — all 232 FRI
queries + the single-call Phase-A path — returned `true` on anvil in one eth_call:
**2.3 s, 2,478,522,559 gas** (`scripts/full-strength-verify.ts`). The
`verifyZkSound` half alone is ~105M + ~1.5M/query. This is an L2 /
high-limit-chain / multi-tx deployment profile, not an L1 single-block one.

## Methodology

Bulletproof-first: every phase and primitive was validated **byte-exactly against
conformance vectors dumped from the instrumented upstream verifier**
([`binius-zk/binius64`](https://github.com/binius-zk/binius64), rust 1.95) before
integration — the Fiat–Shamir challenger, GF(2^128) GHASH arithmetic, the custom-IV
SHA-256 Merkle scheme, every fold/reduction, all four Phase-A transparent evals,
and the full outer-publics reconstruction. Gas optimization came last, guarded by
the same conformance suite.

## Build & test

```bash
pnpm install
pnpm compile
pnpm test          # ~16 min: includes the production e2e against the real ZK proof
GAS=1 npx hardhat test test/gas-report.test.ts   # gas measurements
```

Notes for the test environment (in-process EDR simulator):
- `hardhat.config.ts` lifts the EIP-7825 per-tx gas cap and raises the block gas
  limit — the correctness-first verifier is deliberately expensive.
- The simulator is host-memory-limited (killed past ~64 FRI queries or ~170k GF128
  muls per call — **not** out-of-gas). Tests therefore run a 64-query FRI subset
  and split Phase-A's private-segment accumulation across calls; the single-call
  full-strength path (`verify`, `nQueries = 232`) is the real-node target and
  shares the same code.

## Layout

```
contracts/
├── BiniusZkVerifier.sol      # THE production entrypoint
├── BiniusVerifier.sol        # FS walk + FRI + claim link + mulcheck (verifyZkSound)
├── PhaseAVerifier.sol        # Phase-A assert + on-chain publics (hash-bound blobs)
├── PreimageGate.sol          # legacy demo gate over the plain (non-ZK) verifier
├── phases/                   # per-phase transcript consumers (IntMul/BitAnd/Shift/…)
├── libraries/                # GF128, SHA256 (Yul core), Transcript, MerkleVerify,
│                             # FriFold, ZkFri, PhaseA, WiringMle, MonsterEval,
│                             # PublicsBuilder, Lagrange, RsEq, Sumcheck, Multilinear…
├── harnesses/                # test-only wrappers (Harnesses, ConformanceHarness)
└── direct/                   # legacy direct witness checker (non-succinct)
test/
├── zk-production-e2e.test.ts # the headline: hash-bound e2e verify of the real proof
├── zk-verify-sound.test.ts   # FRI + claim link + mulcheck on the production contract
├── zk-tamper-matrix.test.ts  # corruption in every proof region is rejected
├── zk-publics-builder.test.ts# all 2048 outer publics == upstream InstanceGenerator
├── vectors/                  # proof.bin + conformance vectors (same-run dumps)
└── …                         # per-primitive conformance suites
tools/                        # Rust dumpers run inside the upstream clone
```

## Reproducing the vectors

The proof and all conformance vectors come from **one run** of
[`tools/preimage_zk.rs`](tools/README.md) inside an instrumented clone of the
upstream repo (the ZK prover randomizes per run, so same-run consistency matters).
The wiring/constants/domain/shift blobs are circuit constants, reproducible via the
`BINIUS_LOG_*` dump hooks documented in `PORT_PROGRESS.md` (iters 45–56).

## Status & remaining work

- ✅ Production e2e verification of the real ZK keccak pre-image proof (EVM)
- ✅ All soundness checks + deploy-time VK hash-binding + tamper matrix
- ✅ Gas at the practical floor for this construction (~5.8× under the naive port)
- ✅ Full-strength (`nQueries = 232`) single-call run on a real node (anvil, 2.48B gas)
- ⏳ Further cost reduction is protocol-level (hash choice, recursion) — out of scope
