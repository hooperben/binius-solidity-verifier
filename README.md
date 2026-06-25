# binius-solidity-verifier

A Hardhat project building an EVM verifier for **Binius64** proofs.

- **[`VERIFIER_PLAN.md`](VERIFIER_PLAN.md)** — the design: a step-by-step map of
  binius's `Verifier::verify` onto Solidity, the cryptographic primitives, the
  proof wire format, a gas/feasibility analysis, and a phased roadmap.
- **`contracts/`** — the verifier contracts + primitive libraries.
- **`test/`** — Hardhat (mocha + ethers) tests.

> **Two verifiers live here:**
>
> 1. **Direct constraint-system verifier** (`contracts/direct/`) — **working,
>    end-to-end.** A faithful port of binius's `verify_constraints`. It re-checks
>    a full keccak256 witness on the EVM and is tested against vectors generated
>    from the real binius keccak circuit (see below). NOT succinct or ZK — the
>    "proof" is the entire witness vector — but it is a correct, runnable
>    on-chain keccak pre-image check.
> 2. **Succinct BaseFold/FRI verifier** (`contracts/BiniusVerifier.sol`) — the
>    `solidity-verifier/` scaffold; protocol phases still `revert`. **Do not
>    deploy.** See the note on the reference below.

Derived from the `solidity-verifier/` scaffold in
[`pampalodotcom/binius-poseidon2`](https://github.com/pampalodotcom/binius-poseidon2),
which vendors `third_party/binius64`.

> **Important — where the proof system lives.** The vendored `third_party/binius64`
> (in `binius-poseidon2`) has only the circuit frontend, circuit library (incl.
> keccak), core datatypes, and the **direct** witness checker `verify_constraints`
> — **no** succinct/ZK proof system. The full prover + (ZK) verifier lives in the
> upstream repo [`binius-zk/binius64`](https://github.com/binius-zk/binius64)
> (rust 1.95). The direct verifier here is built against the vendored checker;
> the succinct/ZK verifier targets upstream.

## Zero-knowledge proving (working, off-chain)

Binius64 **is** a zero-knowledge proof system: the CLI `--zk` flag selects
`ZKProver`/`ZKVerifier`, and a ZK proof reveals only the public inputs while
hiding the private witness. [`tools/preimage_zk.rs`](tools/README.md) proves a
**keccak256 pre-image in zero-knowledge** — message + length are *private*
witness, only the digest is public — and:

- generates a ZK proof (~378 KiB), **verified from the digest alone** (the
  verifier never sees the pre-image),
- rejects a tampered digest (sound).

Artifacts are saved in [`test/vectors/zk/`](test/vectors/zk/) as groundwork for an
on-chain witness-hiding verifier.

> **What hides the witness:** ZK mode hides wires created with `add_witness()`;
> `add_inout()` wires are public. The stock keccak example marks the message as
> *public* `inout` — so hiding the pre-image requires building the circuit with
> the message as private witness (as `preimage_zk.rs` does).

**On-chain ZK is the next port.** The off-chain verifier's phases —
IntMul Reduction → BitAnd Reduction → Shift Reduction → Public Input →
PCS Opening — are exactly what `BiniusVerifier.sol` stubs. Making `verify()`
accept a ZK proof against only the public digest is the path to an on-chain
witness-hiding verifier.

## Layout

```
binius-solidity-verifier/
├── VERIFIER_PLAN.md
├── hardhat.config.ts            # solc 0.8.28, viaIR + optimizer
├── contracts/
│   ├── direct/
│   │   └── DirectConstraintVerifier.sol  # port of verify_constraints (WORKING)
│   ├── IBiniusVerifier.sol      # external interface (succinct)
│   ├── BiniusVerifier.sol       # verify() with the 9 phases mapped/stubbed
│   ├── Types.sol                # VerificationKey + Proof structs
│   ├── libraries/
│   │   ├── Word.sol             # Binius64 u64 shift/rotate semantics (8 variants)
│   │   ├── GF128.sol            # GF(2^128) GHASH-field arithmetic (add/mul/inv)
│   │   ├── SHA256.sol           # raw SHA-256 block compression (64-round core)
│   │   ├── Transcript.sol       # SHA-256 Fiat–Shamir challenger
│   │   └── MerkleVerify.sol     # SHA-256 Merkle path (leaf=precompile, inner=SHA256.compress)
│   └── harnesses/Harnesses.sol  # test-only wrappers around the internal libs
├── tools/gen_vector.rs          # Rust: build keccak circuit -> JSON vector (see tools/README.md)
└── test/
    ├── direct-keccak.test.ts    # END-TO-END keccak256 pre-image verification
    ├── vectors/                 # generated keccak constraint-system fixtures
    └── word / gf128 / sha256 / merkle / transcript suites
```

## Build & test

```bash
pnpm install
pnpm compile
pnpm test
```

## Direct verifier — end-to-end (working)

`contracts/direct/DirectConstraintVerifier.sol` ports
`binius_core::verify::verify_constraints` and its `Word` shift semantics
(`contracts/libraries/Word.sol`, all 8 shift variants). The test
`test/direct-keccak.test.ts` loads a constraint system + witness generated from
the real binius keccak circuit (1697 AND constraints, ~14k terms for a one-block
message) and, on the EVM:

- verifies the valid witness (`verify(...) == true`),
- confirms the digest embedded in the verified witness equals the EVM's own
  `keccak256(message)` — the pre-image binding,
- rejects a tampered digest and a tampered witness word.

Run `pnpm test`; vectors are regenerated via [`tools/`](tools/README.md).

## Succinct verifier — phase status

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
