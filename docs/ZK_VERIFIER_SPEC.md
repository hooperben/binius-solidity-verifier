# ZK verifier (Phase 3) — port reference

`ZKVerifier::verify` (`crates/verifier/src/zk_config.rs:175`). North star: walk the
real 387 KB ZK keccak proof e2e. ZK verify samples 265 FS challenges (plain = 91).

## KEY: different channel, deferred FRI
Plain verifier uses `BaseFoldVerifierChannel` (FRI runs inline in
verify_oracle_relations). ZK uses `BaseFoldZKVerifierChannel`: verify_oracle_relations
only QUEUES; the opening is ONE combined batched-ZK FRI over **4 oracles**, run in
`finish()`. So the plain FRI.sol does NOT apply to ZK; the inner phases DO.

## Ordered transcript consumption (ZK)

### A. Pre-inner (ZKWrappedVerifierChannel::new, zk_wrapped_channel.rs:114)
- read 1 digest (32B) = OUTER PRECOMMIT oracle commitment. (observed) — happens
  BEFORE the inner verify's public-observe, so FS diverges from plain immediately.

### B. Inner IOP verify (through the wrapper) — BYTE-IDENTICAL to plain inner
- observe public; read trace root (recv_oracle); IntMul; BitAnd; Shift; RingSwitch
  — EXACTLY the plain reads/samples (wrapper only masks values + builds outer wires).
  ⇒ REUSE contracts/phases/{IntMul,BitAnd,Shift,RingSwitch}.consume.
- inner verify_oracle_relations (verify.rs:257): reads **+1 scalar** (decrypted
  claim) per oracle relation, and DEFERS FRI (no FRI here). (1 oracle ⇒ +1 scalar.)

### C. finish() (zk_wrapped_channel.rs:147) = outer Spartan + combined FRI
**C1. Spartan IOPVerifier::verify (spartan-verifier lib.rs:141):**
- recv_oracle → private oracle digest (32B)
- recv_oracle → mask oracle digest (32B)
- verify_mulcheck: sample log_mul_constraints (r_mulcheck); mlecheck::verify_zk:
  recv_one(mask_eval); sample(batch_challenge); log_mul_constraints rounds of
  [recv_many(2); sample]; recv_one(mask_eval_out); then recv_array<3>(a,b,c).
- sample lambda (1); recv_one(precommit_claim); verify_oracle_relations queues 3
  (no extra reads).
**C2. verify_batch_zk_basefold (basefold_zk_channel.rs:160), 4 oracles:**
- recv_many(4) σ; sample γ.
- batch sumcheck (batch.rs): sample batch_coeff; max_n rounds [recv_many(2); sample].
- recv_many(4) α.
- log_n_oracles = ceil(log2(4)) = 2 samples (outer_challenges).
- verify_mlecheck_basefold_zk_batch (basefold.rs:132): max_n rounds [read_vec(1);
  process_round (cond FRI commit digest); sample]; final process_round; then
  FRIQueryVerifier: sample_bits(index_bits) × n_test_queries (232); decommitment
  stream (Merkle query openings over the combined codeword) + terminal codeword
  (read_scalar_slice(2^(n_final+log_inv_rate)) + Merkle). ← the bulk of 387 KB.

## Params to DUMP (data-dependent; concrete sites, no symbolic CircuitElem)
- n_test_queries (=232 @ log_inv_rate=1), index_bits, fold_arities, n_final_challenges
- log_mul_constraints (outer padded mul count) ; max_n (combined FRI rs_code.log_dim)
- outer log_precommit / log_private / log_mask_dim (4 oracle log_msg_lens)
- combined oracle order: [precommit, inner_trace, private, mask]
Dump sites (concrete F=B128): verify_batch_zk_basefold (basefold_zk_channel.rs:160),
basefold::verify_mlecheck_basefold_zk_batch (basefold.rs:132), FRIQueryVerifier
(fri/verify.rs:195, BINIUS_LOG_QIDX exists), spartan lib.rs:141 (ZK monomorphization
is concrete). n_dummy_wires = n_test_queries = 232; n_dummy_constraints = 2.

## Build plan (consume-first, validate vs the 265-challenge ZK log)
1. Dump the ZK challenge log (preimage_zk + BINIUS_LOG_CHALLENGES = 265) + the
   params above. Save as test/vectors/zk_challenges.json + zk params.
2. ZkConsume: precommit digest → reuse inner consume (IntMul..RingSwitch) → +1
   deferred-claim scalar → Spartan (C1) → combined FRI (C2). Validate the 265
   challenges + cursor lands at 387280. Then a ZK verify-e2e test.
3. Soundness later (additive).
