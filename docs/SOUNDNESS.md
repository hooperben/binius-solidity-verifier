# SOUNDNESS — what `BiniusZkVerifier.verify` actually enforces

> Status 2026-07-04 (iter 59): the production entrypoint verifies the real binius64
> ZK keccak pre-image proof end-to-end on the EVM. This document is the soundness
> argument: what is checked, what binds it, and what residual assumptions remain.

## 1. The statement being verified

"I know a message whose keccak256 equals the public digest" — the message (and its
length) are private witness wires; only the digest is public. Prover:
`tools/preimage_zk.rs` on the upstream `binius-zk/binius64` `ZKProver`. The proof is
zero-knowledge (per-run blinding; the pre-image is information-theoretically hidden
in the masked oracles).

## 2. Architecture (three deployed contracts, one entrypoint)

```
BiniusZkVerifier.verify(publicInputs, proof, aux, nQueries)
 ├─ require keccak256(aux.twtab) == twtabHash              (deploy-bound)
 ├─ BiniusVerifier.verifyZkSound(...)                      [contract 2]
 │    • full Fiat–Shamir walk (157 challenges; byte-exact vs upstream)
 │    • mulcheck assert: a·b − c == mlecheck_zk reduction  (§4.3)
 │    • FRI query decommitment, per query:                 (§4.1)
 │        Merkle binding (4 codeword + 2 fold oracles + terminal)
 │        fold-chain claim consistency (claim₀ → fold0 → fold1 → terminal)
 │      + terminal repetition (low-degree) check
 │    • Phase-B claim link: final_sumcheck_value == final_fri_value (§4.2)
 └─ PhaseAVerifier.verifyPhaseA(...)                       [contract 3]
      • require keccak256 of wiring/constants/domain/shift blobs == deploy hashes
      • outer publics vector reconstructed ON-CHAIN (§5)
      • Phase-A assert: sumcheck_reduced_eval ==
          Horner(αᵢ·tevalᵢ·padEqᵢ, batch_coeff)            (§4.4)
```

Everything an attacker could vary is either: (a) deploy-time-committed VK data
(hash-checked calldata blobs), (b) the public input (part of the statement), or
(c) read from / derived via the Fiat–Shamir transcript of the proof itself. There is
no unbound input in any check.

## 3. Fiat–Shamir binding

`Transcript.sol` is byte-exact vs the upstream SHA-256 challenger (conformance:
`challenger.test.ts`, `zk-full.test.ts` — all 157 challenges of a real verify match).
Every proof read is observed before subsequent challenges are sampled, so all
challenges used by the checks below are bound to everything read before them.

## 4. The four algebraic checks (all conformance-tested against upstream dumps)

### 4.1 FRI proximity (ZkFri.verifyFri)
Per sampled query index (FS-derived, `sampleBits(17)`): the four codeword-oracle
cosets are Merkle-bound to their commitments (leaf sha256 → branch → shared layer →
`computeRoot` == committed root; custom-IV SHA-256 compression, byte-exact vs
upstream); `claim₀ = Σᵢ extrapolateLine(cosetᵢ, γ)·eqTensor(outer)ᵢ`; each fold oracle
requires `claim == coset[idx & 7]` then folds (`FriFold.foldChunk`, per-layer NTT
twiddle table); the fully-reduced claim must equal `terminate_codeword[idx >> 6]`;
finally BOTH terminal cosets must fold (final challenges) to the same value —
the committed codeword has the claimed low degree.

### 4.2 Phase-B claim link (ZkFri.verifyClaimLink)
Recomputes `final_sumcheck_value` (s′ from the α reads + outer/Phase-A challenges,
threaded through the 16 mlecheck rounds) and requires it equals the FRI terminal
fold value. This ties the entire FRI reduction to the committed batched evaluation
claim — a bad witness cannot detach the FRI argument from the claims.

### 4.3 Mulcheck (inline in verifyZkSound)
The outer Spartan constraint check: `a·b − c == eval_out`, where `eval_out` is the
Libra-masked zerocheck reduction over the 2^16 outer multiplication constraints.
This enforces constraint satisfaction of the OUTER circuit — which is the circuit
that (symbolically) re-ran the inner verifier, so the inner verifier's deferred
asserts (BitAnd a·b−c, IntMul phases, shift check_eval, ring-switch consistency) are
all encoded as outer constraints and enforced here + in §4.4 + §4.1 collectively.

### 4.4 Phase-A batched opening (PhaseA.assembleWithPriv)
`sumcheck_reduced_eval == Σᵢ αᵢ·teval_i·padEqᵢ` (batched): LHS = the σ/γ-masked
claims (trace = deferred claim, precommit = its read, mask = mask_eval_out,
private = Horner([a,b,c],λ) ⊖ public_eval ⊖ precommit_claim) Horner-batched and
threaded through the 16-round Phase-A sumcheck. RHS = the four transparent evals:
trace = rs_eq + rsBc·pubcheckEq; mask = libra; precommit/private = the wiring MLE
(sparse sum over the deploy-committed operand blobs, 233k refs). `public_eval` is
the wiring MLE over the Public segment with the RECONSTRUCTED publics (§5).

## 5. The outer publics vector (bound by construction)

The 2048-entry vector is NOT independently FS-observed upstream; its binding comes
from being a deterministic recomputation. `PublicsBuilder.build` reconstructs it
on-chain: `[constants(383, hash-bound) | encodePublic(publicWords)(64) | the inner
walk's read+sample values in exact inout-allocation order (968, via Transcript
recording) | derived(193) | zeros]`. The 193 derived values are recomputed from
FS-bound values: the BitAnd extrapolation publics (terms/prefix-products at z), the
64 l̃ Lagrange evals, the shift monster eval (`MonsterEval`, 13,913 deploy-committed
operand refs), and rsBc·pubcheck_claim. Conformance: all 2048 == the upstream
`InstanceGenerator` vector (`zk-publics-builder.test.ts`). The circuit deliberately
does NOT constrain derived publics (verified: no public-only constraint row touches
them), so this reconstruction is REQUIRED for soundness — supplying them unbound
would allow post-challenge grinding.

## 6. Test strength vs. real-node strength

| Check | in tests (EDR) | on a real node |
|---|---|---|
| FRI queries | 64 (of 232) | 232 → full ~`SECURITY_BITS` target |
| Phase A private teval | chunked `privateAcc` calls + injected | single `verifyPhaseA` call |
| Composition | `verifyForTest`, nQueries=4 + halves separately | `verify`, one call |

The differences are purely the in-process simulator's host-memory ceiling (SIGKILL
past ~64 FRI queries or ~170k GF128 muls per call — not out-of-gas). All paths share
the same code; the injected teval feeds the same assert (a wrong hint fails Phase A).

## 7. Residual assumptions / remaining work

1. ~~Run `verify` (single call, nQueries=232) on a real node~~ — **DONE 2026-07-06**:
   on anvil (`scripts/full-strength-verify.ts`), `verify(232)` returned `true` in a
   single call — 2.3 s, 2,478,522,559 gas (all 232 FRI queries + the single-call
   Phase-A path with the internal private-segment eval). The in-process-simulator
   memory ceiling was confirmed to be a test-environment artifact only.
2. **VK provenance**: the deploy-time hashes commit to blobs dumped from the
   upstream circuit (`test/vectors/wiring/*`, `zk_outer_constants.json`,
   `zk_domain.json`, `fri_twtab.json`). Trusting the deployment = trusting that
   these blobs describe the intended keccak pre-image circuit. They are
   reproducible from the vendored upstream (BINIUS_LOG_* dumps, see PORT_PROGRESS).
3. **Keccak-specialization**: dims (logNAnd=11, logWordCount=11, logMul=16, oracle
   dims [11,10,16,9], lifts [5,6,0,7], fold arities [3,3], 232 queries) are
   hardcoded to this circuit. A different circuit needs regenerated blobs + dims.
4. **Upstream protocol pinning**: the port matches binius-zk/binius64 as of the
   2026-07 clone (inner = 87 samples, IntMul r_I^b). Upstream drift requires
   re-validation (the conformance suite catches it — see iter 49's migration).
5. Gas (post first optimization pass — GF128 4-bit-windowed mul, SHA-256 Yul core,
   Transcript word-ops): `verifyZkSound` ≈ 105M + ~1.5M per FRI query (232-query
   ≈ 450M); the FULL production `verify(232)` including the single-call Phase-A
   (tensors + 233k wiring records + monster + publics) measured **2.478B gas** on
   anvil. Far above an L1 single-block budget — L2, multi-tx (the chunked Phase-A
   pattern), or a recursive wrapper is the deployment path. Remaining head-room is
   protocol-level (hash choice, preprocessing commitments, recursion).
