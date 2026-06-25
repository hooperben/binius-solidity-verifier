# FRI/BaseFold opening (keccak case) — port reference

keccak params (log_witness_elems=10, log_inv_rate=1): log_msg_len=10,
log_batch_size=4, fold_arities=[] (no intermediate FRI oracles), n_test_queries=232,
index_bits=7, n_final_challenges=6, terminal_codeword_len=128, coset=2^4=16,
shared Merkle layer=2^7=128 digests. Salt_len=0. Merkle: SHA-256 leaf (std) +
Sha256Compression inner (custom IV) — already in SHA256.sol/MerkleVerify.sol.

## Consumption (DONE — contracts/phases/FRI.sol)
- basefold loop r=0..9: read_vec(2) observed; if r==4 read 32B commit digest observed; sample fold challenge. (10 samples)
- final process_round (r=10): no read.
- query phase: sample_bits(7)×232 (no proof bytes; omitted — nothing samples after);
  decommitment (fast-skipped, 65536 B): 128 layer digests, 232×16 coset B128, 128 terminal B128.

## Soundness (TODO — Phase 2) — from crates/iop/src/{basefold.rs, fri/verify.rs, fri/fold.rs}
- basefold sumcheck: each round recover/evaluate (use Sumcheck.reduce, deg 2) threading the claim;
  the fold challenges fold the codeword. Final sumcheck value = reduced claim.
- FRI fold verifier: process_round folds round messages; commitment(s) at commit rounds.
- Query phase per query (232): sample_bits index; open Merkle leaf (coset of 16 B128) at index,
  verify Merkle path against the trace root (leaf hash = sha256 of 16×16 LE bytes;
  inner = MerkleVerify.hashInner); fold the coset with the fold challenges; check consistency
  down to terminal. verify_terminal: terminal codeword (128 B128) committed under the round-4
  commitment; verify_vector + fold + repetition-code check → final_fri_value.
- Final: assert_zero(final_sumcheck_value - final_fri_value * transparent_eval), where
  transparent = ring_switch eq · pubcheck eq combined with batch_coeff (needs ring-switch +
  pubcheck eval — see RingSwitch/Shift outputs). This is THE soundness crux.
- This is the largest soundness chunk; split into: basefold sumcheck fold; per-query Merkle+fold;
  terminal; final transparent check.

## To dump for soundness validation
Instrument or dump from nonzk_dump: the FRI params (fold_arities, n_test_queries, index_bits,
n_final, terminal len), the basefold per-round claims, the query indices (sample_bits outputs),
and the final_sumcheck_value / final_fri_value / transparent_eval. Use BINIUS_LOG_CHALLENGES +
add targeted eprintln in basefold.rs/fri/verify.rs for the intermediate field values.
