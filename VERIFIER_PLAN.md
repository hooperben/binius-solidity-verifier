# Binius64 on-chain verifier — design & implementation plan

This document maps the Binius64 `Verifier::verify` function onto a Solidity
contract: what the verifier actually does, which primitives it needs, what the
proof looks like on the wire, a realistic gas/feasibility assessment, and a
phased plan to implement it.

> **Status:** design + scaffold. The contracts in `contracts/` compile and lay
> out every step, but the protocol phases are stubbed (`revert`). This is a map
> and a skeleton, **not** an audited or working verifier. See *Feasibility* and
> *Recommendation* before committing to the full build.

---

## 1. What is being verified

Binius64 proves: *"I know a witness (value vector) that satisfies a given
constraint system."* The constraint system is built from three constraint
families produced by the `CircuitBuilder`:

- **BitAnd** constraints — `a & b == c` over 64-bit words,
- **IntMul** constraints — `a * b == (hi, lo)` 64×64→128 multiplications,
- **Shift / linear** constraints — XOR/rotate/shift/linear relations.

Public inputs (`inout` wires — e.g. our Keccak digest or Poseidon2 digest) are a
prefix of the value vector and are bound into the transcript.

The proof system is a **BaseFold IOP**: polynomial-IOP reductions (sumcheck) for
the three constraint families, a **ring-switch** step that moves a GF(2¹²⁸)
evaluation claim down to GF(2), and a **FRI**-based polynomial commitment opening
over a Reed–Solomon code, with **Merkle** commitments.

Source of truth: `third_party/binius64/crates/verifier/src/verify.rs`
(`IOPVerifier::verify`). Everything below references it.

---

## 2. The cryptographic primitives (and why EVM-friendliness is unusually good)

| Primitive | Binius choice | EVM cost |
| --------- | ------------- | -------- |
| Transcript hash (Fiat–Shamir) | **SHA-256** (`HasherChallenger<Sha256>`) | precompile `0x02`, ~72 gas + 12/word |
| Merkle commitment hash | **SHA-256** (`Sha256HashSuite`: leaf + 2-to-1 compression) | precompile `0x02` |
| Field | **GF(2¹²⁸)**, GHASH poly `X¹²⁸+X⁷+X²+X+1` (`BinaryField128bGhash`) | no precompile — implement in Solidity |
| Small field | GF(2) / GF(2⁸) AES tower (challenges, basis) | cheap (bit ops) |
| RS code / PCS | FRI (BaseFold), 96-bit security | many Merkle-path checks |

**The good news:** every hash is **SHA-256**, which is a cheap EVM precompile.
Many ZK systems use Keccak/Grøstl/Poseidon for the transcript and Merkle tree,
which on the EVM are either expensive (Keccak in a non-native domain) or absurd
(Grøstl). Binius64's `Std*` config uses SHA-256 end-to-end, so the *hashing*
portion of on-chain verification is dominated by a precompile.

**The hard part:** GF(2¹²⁸) multiplication has no precompile. It's a carryless
(polynomial) multiply of two 128-bit values into 256 bits, then reduction by the
GHASH polynomial. Binius's exact algorithm is in
`crates/field/src/arch/portable/arithmetic/ghash.rs` (`ghash_mul` /
`reduce_64`). Addition is just XOR. See `contracts/libraries/GF128.sol`.

> **Representation caveat:** binius uses the BearSSL GHASH representation
> ("does not conform to the bit-endianness of the GCM spec"). The Solidity
> `GF128.mul` must be **conformance-tested** against `BinaryField128bGhash::mul`
> with generated vectors before it can be trusted (see §7).

---

## 3. `verify()` step by step → Solidity

The Rust pipeline (`IOPVerifier::verify`), in order, with the Solidity mapping.
Every "sample" is a Fiat–Shamir challenge drawn from the SHA-256 transcript;
every "receive/read" consumes bytes from the proof.

| # | Phase (Rust) | What it does | Solidity counterpart |
| - | ------------ | ------------ | -------------------- |
| 0 | `public.len()` check + `observe_many(encode_public(public))` | bind public inputs (pairs of words → one B128) into the transcript | `Transcript.observe`, `_encodePublic` |
| 1 | `channel.recv_oracle()` | read the trace **Merkle root** (32-byte SHA-256 commitment) and observe it | read `proof.traceRoot`, `Transcript.observe` |
| 2 | `verify_intmul_reduction` | sumcheck reduction for IntMul constraints → evaluation claims `(a,b,c_lo,c_hi)` at a point | `Sumcheck.verify` + claim assembly |
| 3 | `verify_bitand_reduction` | zerocheck (sumcheck) for BitAnd: mix small-field (fixed `0x2,0x4,0x10`) + sampled big-field zerocheck challenges → `(a,b,c)` evals at `eval_point`, plus `z_challenge` | `Sumcheck.verifyZerocheck` |
| 4 | build `intmul_claim` | combine IntMul evals via Lagrange coeffs over `domain_subspace` at the shared univariate challenge `r_zhat_prime` | `GF128` + `_lagrangeEvals` |
| 5 | `shift::verify` | verify the shift/linear-operator reduction tying BitAnd & IntMul claims to the committed trace; returns eval point `(r_j, r_y)` and a witness-eval claim | `Shift.verify` (largest sub-module) |
| 6 | `shift::check_eval` | evaluate the operator/transparent polynomials at the challenge and check the public-input consistency | `Shift.checkEval` |
| 7 | `ring_switch::verify` | reduce the GF(2¹²⁸) witness-eval claim to a GF(2)-packed multilinear sumcheck claim; returns `eq_r_double_prime`, `sumcheck_claim` | `RingSwitch.verify` |
| 8 | batch public-input check + `verify_oracle_relations` | sample `batch_coeff`, fold the pubcheck claim into the sumcheck claim, then run **BaseFold/FRI**: for each of `n_test_queries` queries, verify a Merkle path into the trace commitment and check the FRI folding relations down to the base layer; finally check the claimed evaluation via the `transparent` closure (ring-switch eq · pubcheck eq) | `Fri.verifyOracleRelations` + `MerkleVerify.verifyPath` (the gas-dominant loop) |

If every check passes, the proof is valid for the given `public` inputs.

### Setup / verification key (`Verifier::setup`)

Computed once per constraint system, off-chain, and embedded as a **verification
key** (immutable contract state / constructor args):

- `log_public_words`, `log_witness_elems`, `log_witness_words`
- FRI params: `log_inv_rate`, `fri_arity`, `n_test_queries`
  (`calculate_n_test_queries(96, log_inv_rate)`), fold schedule, `log_code_len`
- constraint counts: `n_and_constraints`, `n_mul_constraints` (drive the number
  of sumcheck rounds: `log2` of each)
- the `domain_subspace` / `extended_subspace` basis constants and the fixed
  small-field zerocheck challenges `[0x2, 0x4, 0x10]`.

See `contracts/Types.sol::VerificationKey`.

---

## 4. Proof wire format

The proof is the `VerifierTranscript` byte stream. The verifier reads it
strictly in the order the prover wrote it (the table in §3, top to bottom).
Concretely it is a concatenation of:

1. trace Merkle root — 32 bytes (SHA-256),
2. for each sumcheck (IntMul, BitAnd, ring-switch): per round, the round
   polynomial's coefficients as B128 (16 bytes each); the number of rounds =
   `log2` of that check's domain,
3. claimed evaluations emitted between phases (B128 each),
4. FRI layer commitments (32-byte roots per fold layer),
5. FRI query openings: per query, the leaf value(s) plus the sibling hashes
   along the Merkle path (`log_code_len` × 32 bytes), repeated `n_test_queries`
   times,
6. the FRI final (base-layer) message.

A faithful reader must match `binius_transcript`'s serialization exactly
(little-endian B128, length-prefixing). `contracts/libraries/ProofReader.sol`
is the cursor abstraction for this; the field offsets come from replaying
`verify()` against a real proof (see §7, vector generation).

---

## 5. Gas & feasibility

Rough budget for a single-permutation-class circuit (our Keccak/Poseidon2
pre-image), `log_inv_rate = 1`, 96-bit security:

| Cost center | Count (order of magnitude) | Unit | Subtotal |
| ----------- | -------------------------- | ---- | -------- |
| FRI query Merkle paths | `n_test_queries (~100–200)` × `log_code_len (~20–25)` SHA-256 | ~100 gas | ~0.3–1.0M gas |
| Sumcheck rounds | `~Σ log(domain) (~60–90)` rounds × few `GF128.mul` | ~1–5k gas/mul | ~0.5–2M gas |
| Ring-switch / Lagrange / eq evals | ~hundreds of `GF128.mul` | ~1–5k gas | ~0.5–1M gas |
| Transcript | ~hundreds of SHA-256 | ~100 gas | ~0.1M gas |

**Estimated total: low single-digit to low tens of millions of gas.** That is
above a normal 30M block gas limit only in the worst case, and very sensitive to
(a) `GF128.mul` gas, (b) `n_test_queries`, (c) proof size / number of rounds.
It is **plausible on an L2** (cheap gas, large limits) and **borderline on L1**.

The two levers that matter most:
- **`GF128.mul` cost.** A tight assembly clmul (256-bit schoolbook via 8×8
  64-bit limb carryless products + GHASH reduction) is the make-or-break
  micro-optimization.
- **`n_test_queries`.** Driven by `log_inv_rate`; a higher rate (bigger proof)
  buys fewer queries. There's a proof-size/verify-gas tradeoff to tune.

---

## 6. Recommendation (read before building the whole thing)

Two viable paths:

1. **Native on-chain Binius verifier (this plan).** Feasible-ish *because the
   hashing is SHA-256*, but it is a large, high-fidelity port (sumcheck,
   ring-switch, FRI, Merkle, GF(2¹²⁸)) — realistically a multi-week effort plus
   an audit, and likely L2-only on gas. Best if you specifically want Binius
   proofs verified directly on-chain.

2. **SNARK wrapper (usually the pragmatic choice).** Prove "the Binius verifier
   accepts this proof" inside a small Groth16/PLONK circuit over BN254, and put
   a ~250k-gas Groth16 verifier on-chain. You get cheap, constant-size L1
   verification at the cost of an extra proving step. Most production "exotic
   proof system → EVM" pipelines do this.

If the goal is "a digest commitment verifiable on Ethereum cheaply," option 2
(or even just posting the digest as a public input to a wrapper) dominates. If
the goal is research into native Binius-on-EVM, option 1 is the path and this
plan is the blueprint.

---

## 7. Phased implementation roadmap

Each phase is independently testable against vectors generated from the vendored
Rust verifier (`cargo run` a small tool that prints intermediate transcript
state / field products / Merkle roots).

- **Phase A — primitives (tractable now).**
  - `GF128.sol`: add (XOR) ✔, mul (clmul + GHASH reduce) — *implemented, pending
    conformance vectors*, inverse (Itoh–Tsujii / `x^(2^128-2)`).
  - `Transcript.sol`: SHA-256 challenger matching `HasherChallenger` exactly
    (seed `sha256("")`, feed-forward, index-counter domain separation on
    sample↔observe transitions).
  - `MerkleVerify.sol`: SHA-256 leaf + 2-to-1 path verification.
  - **Deliverable:** unit tests vs. Rust-generated vectors (field products,
    transcript challenges, Merkle roots).
- **Phase B — proof reader + setup/VK.** `ProofReader.sol` cursor; encode the
  `VerificationKey` from `Verifier::setup`; wire `BiniusVerifier.verify` to read
  the root and bind public inputs (phases 0–1). Round-trip a real proof's header.
- **Phase C — sumcheck.** `Sumcheck.sol` round verification (incl. the zerocheck
  variant with fixed small-field challenges). Cover IntMul + BitAnd (phases 2–4).
- **Phase D — shift + ring-switch.** Port `shift::verify`/`check_eval` and
  `ring_switch::verify` (phases 5–7). This is the densest field-arithmetic part.
- **Phase E — FRI/BaseFold opening.** `Fri.sol`: per-query Merkle-path + folding
  checks and the final transparent-evaluation check (phase 8). Gas-dominant.
- **Phase F — integration + gas.** End-to-end test: a proof generated by the
  Rust prover for our Keccak circuit verifies on-chain; then optimize
  `GF128.mul` and tune `n_test_queries`.

### Generating conformance vectors

Add a small Rust bin to the workspace (uses the vendored crates) that, for a
fixed proof:
- prints `GF128` products for random pairs,
- prints the first N transcript challenges,
- prints each Merkle root and a sample path,
- dumps the proof bytes,

so every Solidity unit test asserts against the canonical Rust output — the same
"reference == implementation" discipline used for the hash circuits in this repo.
