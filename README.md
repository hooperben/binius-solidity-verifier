# binius-solidity-verifier

A Hardhat project building an EVM verifier for **Binius64** proofs.

- **[`VERIFIER_PLAN.md`](VERIFIER_PLAN.md)** — the design: a step-by-step map of
  binius's `Verifier::verify` onto Solidity, the cryptographic primitives, the
  proof wire format, a gas/feasibility analysis, and a phased roadmap.
- **`contracts/`** — the verifier contracts + primitive libraries.
- **`test/`** — Hardhat (mocha + ethers) tests.

> **Status: scaffold under construction.** The contracts compile and lay out
> every verification phase, but the protocol phases (`_verifyIntMulReduction`,
> `_verifyBitAndReduction`, `_verifyShiftReduction`, `_verifyRingSwitch`,
> `_verifyPcsOpening`) still `revert` (unimplemented). We fill in and test one
> phase at a time. **Do not deploy.**

This is derived from the `solidity-verifier/` scaffold in
[`pampalodotcom/binius-poseidon2`](https://github.com/pampalodotcom/binius-poseidon2),
which also vendors the Rust reference (`third_party/binius64`, crate
`binius-core`) used to generate conformance vectors.

## Layout

```
binius-solidity-verifier/
├── VERIFIER_PLAN.md
├── hardhat.config.ts            # solc 0.8.28, viaIR + optimizer
├── contracts/
│   ├── IBiniusVerifier.sol      # external interface
│   ├── BiniusVerifier.sol       # verify() with the 9 phases mapped/stubbed
│   ├── Types.sol                # VerificationKey + Proof structs
│   ├── libraries/
│   │   ├── GF128.sol            # GF(2^128) GHASH-field arithmetic (add/mul/inv)
│   │   ├── SHA256.sol           # raw SHA-256 block compression (64-round core)
│   │   ├── Transcript.sol       # SHA-256 Fiat–Shamir challenger
│   │   └── MerkleVerify.sol     # SHA-256 Merkle path (leaf=precompile, inner=SHA256.compress)
│   └── harnesses/Harnesses.sol  # test-only wrappers around the internal libs
└── test/                        # sha256 / gf128 / merkle / transcript suites
```

## Build & test

```bash
pnpm install
pnpm compile
pnpm test
```

## Phase status

- **Phase A — primitives.**
  - `SHA256.compress` — **implemented + tested.** The 64-round block-compression
    core is self-validated against the EVM `sha256` precompile for single-block
    messages (including the canonical `sha256("abc")` vector).
  - `MerkleVerify` — inner-node compression now uses `SHA256.compress` seeded
    with `CUSTOM_IV = sha256("BINIUS SHA-256 COMPRESS")` (confirmed in tests);
    path inclusion verifies, tampering is rejected.
  - `GF128` — add/mul/sqr/inv tested for the field axioms (commutativity,
    distributivity, associativity, identity, inverses).
  - `Transcript` — smoke-tested (determinism, distinctness, input sensitivity).
- **Phases B–F** — not started. See `VERIFIER_PLAN.md` §7.

### Conformance vs the Rust reference (next step)

The primitive *algebra* is validated, but the **byte-exact** behaviour still
needs vectors generated from `binius-core`:

- `GF128.mul` vs `BinaryField128bGhash::mul` (BearSSL representation / bit-endianness),
- the `Transcript` challenge stream vs `HasherChallenger<Sha256>`,
- `MerkleVerify.hashInner` IV→state mapping and left/right ordering vs `Sha256Compression`.

The plan is a small Rust bin against the vendored `binius-core` crate that dumps
these reference values for the Solidity tests to assert against (VERIFIER_PLAN.md §7).
