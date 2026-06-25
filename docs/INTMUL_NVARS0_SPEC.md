# IntMul reduction at n_vars=0 (keccak) — port reference

Keccak has n_mul=0 → padded to 1 → `log_n_constraints=0` (n_vars=0), `log_bits=6`
(2^6=64). Read/sample COUNTS are fully static. Consumption is implemented in
`contracts/phases/IntMul.sol` (validated: 28 challenges + cursor). This doc keeps
the **soundness asserts** for when they're layered on (they're local field
algebra over read values; they do NOT affect Fiat–Shamir / downstream phases).

## Consumption sequence (DONE in IntMul.sol)
- S0a sample_many(0)=0; S0b recv_one (exp_eval).
- Prodcheck 6 levels L=1..6: (L-1) mlecheck rounds [recv 2; sample]; recv_array<2>; sample r. (21 samples, 42 reads, 6 asserts)
- Phase1: recv_many(64) b_leaves; 1 assert.
- Phase2: local (frobenius_twist).
- Phase3: sample batch_coeff; recv_many(64) b_evals; recv_one gpow_a; recv_array<2> c_lo,c_hi; 1 assert.
- Phase4: depth 0..4: sample batch_coeff; recv_many(2·3·2^depth = 6,12,24,48,96); 1 assert each (5).
- Phase5: sample batch_coeff; 4× recv_many(64); 1 assert.
- Totals: 616 reads, 28 samples, 14 asserts.

## Local computations (needed for asserts + IntMulOutput)
- `eq_ind` over empty points = 1 everywhere (n_vars=0). Removes all eq work.
- `evaluate_univariate(coeffs, x)` = Horner low→high (have it in Sumcheck Horner).
- Phase2 `inv_frobenius(x,i) = x^(2^(128-i))` (repeated squaring 128-i times), for each of 64 b_leaves.
- Phase5 `normalize_a_c_exponent_evals`: g = B128 MULTIPLICATIVE_GENERATOR;
  conjugate_t = g^(2^t) for t in 0..128; inv_factors[t] = (conjugate_t - 1)^{-1};
  lo_inv = inv_factors[0..64], hi_inv = inv_factors[64..128];
  a_evals[i]=(a_sel[i]-1)*lo_inv[i]; c_lo_evals[i]=(c_lo_sel[i]-1)*lo_inv[i];
  c_hi_evals[i]=(c_hi_sel[i]-1)*hi_inv[i]  (i in 0..64).
  NOTE need B128 MULTIPLICATIVE_GENERATOR value (dump from Rust).

## The 14 assert_zero checks (subtraction = XOR in GF(2^128))
- Prodcheck per level (6): `eval_0 * eval_1 - eval == 0` (eval from that level's mlecheck; level1 eval=exp_eval).
- Phase1 (1): `evaluate_inplace_scalars(b_leaves(64), z_suffix(6)) - prodcheck_eval == 0`.
  (evaluate_inplace_scalars = multilinear extension fold of 64 evals at 6-coord point z_suffix = the 6 prodcheck r's.)
- Phase3 (1): `evaluate_univariate([ b_evals[i]*(A-1)+1 for i in 0..64, C_lo*C_hi ], batch_coeff)
  - evaluate_univariate([twisted_evals(64), exp_eval], batch_coeff) == 0`  (A=gpow_a_eval).
- Phase4 per depth (5): with input evals_in (len m=3·2^depth), recv M (len 2m), B=batch_coeff:
  `evaluate_univariate([M[2j]*M[2j+1] for j in 0..m], B) - evaluate_univariate(evals_in, B) == 0`.
  evals_in for depth0 = [gpow_a, gpow_c_lo, gpow_c_hi]; thereafter = prior M.
- Phase5 (1): evals(161) = a_prod(32)‖c_lo_prod(32)‖c_hi_prod(32)‖[0]‖b_evals_pre(64);
  expected = [pairwise products of (a_sel‖c_lo_sel‖c_hi_sel)(96)] ‖ [a_evals[0]*b_evals[0]-c_lo_evals[0]] ‖ b_evals(64);
  assert evaluate_univariate(expected,B) - evaluate_univariate(evals,B) == 0.
  (a_evals/c_lo/c_hi from normalize; b_evals = phase5 recv, NOT phase3's.)

## IntMulOutput (feeds shift::verify intmul_claim)
- eval_point = [] (n_vars=0).
- a_evals,c_lo_evals,c_hi_evals (len 64 each) from normalize; b_evals (64) = phase5 recv.
- Downstream (shift) uses these via Lagrange combine over domain_subspace at r_zhat_prime.
  NOTE: only needed for the shift-phase soundness; not for FS consumption.

Full detail: agent spec in iter-7 transcript; key file `crates/verifier/src/protocols/intmul/verify.rs`.
