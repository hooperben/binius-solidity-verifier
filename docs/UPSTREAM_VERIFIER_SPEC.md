# Upstream Binius64 verifier — port reference

Mapped from `binius-zk/binius64` (cloned in scratchpad). This is the byte-exact
spec the Solidity port targets. Entry: `Verifier::verify`
(`crates/verifier/src/verify.rs:373`) → `IOPVerifier::verify` (`:106`).

## Channel → transcript mapping (crucial)

From `crates/iop/src/basefold_channel.rs`:
- `recv_one()` → `message().read_scalar::<B128>()` — 16 bytes LE, **observed**.
- `recv_many(n)` → `read_scalar_slice(n)` — n×16 LE, observed.
- `recv_array::<N>()` → `read::<[B128;N]>()` — N×16 LE, observed.
- `recv_oracle()` → `read::<Digest>()` — **32-byte SHA-256 digest**, observed.
- `sample()` → `CanSample::sample` — deserialize 16 bytes from challenger sampler (no proof bytes).
- `sample_many(n)` / `sample_array` → n × sample().
- `observe_many(vals)` → `observe().write_scalar_slice` — FS only, no proof read.
- `assert_zero(x)` / `compute_public_value(...)` — local, no I/O.

Three transcript modes (`crates/transcript/src/transcript.rs`):
- `message()` — reads proof tape **and observes** read bytes into FS.
- `decommitment()` — reads proof tape **without** observing (FRI openings/terminal codeword).
- `observe()` — observes into FS **without** reading proof (public input).

## Ordered sequence of `IOPVerifier::verify`

0. Public-input length check (no I/O).
1. `observe_many(encode_public(public))` — pack each `[w0,w1]`→`B128=(w1<<64)|w0`,
   `2^(log_public_words-1)` elems, 16B LE each, **observed only**. First thing absorbed.
2. `recv_oracle()` — READ 32B trace Merkle root (observed).
3. **IntMul reduction** `verify_intmul_reduction(log_bits=6, n_vars=log_n_mul, channel)`:
   - sample `n_vars` B128 (initial_eval_point)
   - recv_one (exp_eval)
   - Phase1: prodcheck over 6 layers (each: mlecheck + recv_array<2> + sample r); then recv_many(64); assert_zero
   - Phase2: frobenius_twist (local)
   - Phase3: batch_verify(n_vars,deg3, evals[65]) ; recv_many(64); recv_one; recv_array<2>; assert_zero
   - Phase4: 5× [batch_verify(n_vars,3); recv_many(2·3·2^depth); assert_zero]
   - Phase5: batch_verify(n_vars,3); 4× recv_many(64); assert_zero
4. **BitAnd reduction** `verify_bitand_reduction`:
   - small_field_zerocheck_challenges = first min(3,log_n_and) of [0x2,0x4,0x10] (no draw)
   - sample (log_n_and - n_small) B128 (big_field zerocheck challenges)
   - `verify_with_channel`: recv_many(64); sample z; sumcheck(deg2, n=log_n_and rounds); recv_array<3>(a,b,c); assert_zero(a*b-c-eval)
5. Build IntMul OperatorData (local Lagrange over domain_subspace at r_zhat_prime).
6. **Shift reduction** `shift::verify`:
   - sample bitand_lambda; sample intmul_lambda
   - verify_sumcheck(12, deg2) → gamma, r_j(6)/r_s(6)
   - verify_sumcheck(log_word_count, deg2) → r_y
   - recv_one (witness_eval)
7. **Shift check_eval** (local): compute monster_eval, assert_zero(witness_eval*monster_eval - eval).
8. **Ring-switch** `ring_switch::verify` (log_packing=7):
   - recv_many(128) (s_hat_v); assert_zero; transpose (local); sample 7 B128 (r_double_prime); local eq + sumcheck_claim.
9. Public-input batching: local pubcheck_claim; sample batch_coeff; batched_claim = sumcheck_claim + batch_coeff·pubcheck_claim.
10. **verify_oracle_relations** → `basefold::verify`:
    - n_vars = fri_params.log_msg_len(); loop n_vars: read_vec(2) sumcheck coeffs (observed); fri_fold.process_round (conditionally READ 32B digest on commit rounds); sample fold challenge.
    - final process_round (conditionally READ digest); finalize → round_commitments.
    - FRI query: sample n_test_queries × sample_bits(index_bits) (4B LE u32, mask low bits); switch to `decommitment()`; per query read Merkle leaf openings + branch digests + B128 values (NOT observed); verify_terminal_queries reads `2^(n_final+log_inv_rate)` B128; fold + check.
    - eval_point = challenges reversed; transparent_eval (local); assert_zero(final_sumcheck - final_fri·transparent).

### Sub-protocol shapes
- plain sumcheck::verify(n,deg): n× [recv_many(deg) ; sample].
- mlecheck::verify(point,deg): n× [recv_many(deg); sample] (recover uses point coord, truncates low coeff).
- batch sumcheck: sample batch_coeff; then sumcheck::verify(n,deg).
- prodcheck (k levels): per level [mlecheck; recv_array<2>; assert_zero; sample r].

## Field B128 = BinaryField128bGhash
- 16 bytes **little-endian** u128 (`m128.rs`: put_u128_le / get_u128_le).
- `<B128 as ExtensionField<B1>>::LOG_DEGREE = 7` (DEGREE 128).
- encode_public packs `(w1<<64)|w0`.

## StdChallenger = HasherChallenger<Sha256> (FS)
`crates/transcript/src/fiat_shamir/hasher_challenger.rs`:
- `default()`: seed = `Sha256::digest([])`; `new(seed)`: hasher=Sha256::new(); update(seed); start **Sampler** {buffer=seed, index=0}.
- Sampling: emit buffer[index..]; on exhaustion `fill_buffer`: `digest = hasher.finalize_reset(); hasher.update(digest); buffer=digest; index=0`. (feed-forward chain: seed, sha256(seed), sha256(sha256(seed)), ...)
- Observing: stream bytes into SHA-256 (64B blocks).
- **Sampler→Observer** (`into_observer`): `hasher.update((index as u64).to_le_bytes())` BEFORE switching (domain separator = #sampled bytes consumed since last fill).
- Observer→Sampler: flush; next sample triggers fill_buffer.
- `sample_bits(bits)`: read 4 bytes from sampler, u32 LE, mask low `bits`.

→ Our `contracts/libraries/Transcript.sol` model (re-hash acc each fill) is
algebraically equivalent IF: acc starts = seed; on sample→observe transition
append le64(index); on fill acc←sha256(acc) and buffer←that. MUST be verified
byte-exact (B0). sample_bits not yet implemented.

## Setup / VerificationKey (`Verifier::setup`, verify.rs:287)
- log_public_words = log2_ceil(value_vec_layout.offset_witness) (≥ LOG_WORDS_PER_ELEM=1; offset_witness power-of-two).
- LOG_WORD_SIZE_BITS=6 (64-bit words); LOG_WORDS_PER_ELEM=1 (2 words/B128).
- log_witness_elems = max(log2_ceil(value_vec_len), 1) - 1.
- log_code_len = log_witness_elems + log_inv_rate.
- fri_arity = optimal constant arity; n_test_queries = calculate_n_test_queries(96, log_inv_rate)
  = ceil(96 / -log2(0.5·(1+2^-log_inv_rate))). SECURITY_BITS=96.
- Constraint counts: n_mul_constraints, n_and_constraints, value_vec_layout.{committed_total_len, offset_witness}; and_/mul_constraints vectors (for check_eval monster eval).
- FRIParams: rs_code(log_dim,log_inv_rate,log_len,subspace), input_oracles, fold_arities, log_terminal_dim, n_test_queries; helpers log_msg_len/index_bits/n_fold_rounds/n_final_challenges.

## Merkle (PCS) — `BinaryMerkleTreeScheme<B128, Sha256HashSuite>`
- Leaf = standard SHA-256 (std IV + padding) of concat of 16B-LE B128 coset values (salt_len=0 non-ZK).
- Inner = `Sha256Compression`: custom IV `Sha256(b"BINIUS SHA-256 COMPRESS")` as 8 u32 (native-endian cast), one raw block compress of left||right (32+32), no padding. Output state words as bytes.  → matches our SHA256.sol + MerkleVerify.sol (verify IV byte order in B-G).

## Gotchas
- Multi-byte LE everywhere except SHA-256 internals (BE length suffix; state words BE in leaf fast path; native-endian IV cast in compression — KAT it).
- FS sample→observe injects le64(index).
- Sampling = feed-forward SHA-256 (finalize_reset then re-absorb digest), not counter mode.
- sample_bits consumes 4 bytes (LE u32) regardless of bits.
- message() observes; decommitment() does not — getting this split wrong diverges FS.
- Public input observed (not read) before the oracle commitment, right after the seed.
