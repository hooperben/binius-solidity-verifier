// Dump a REAL non-ZK Binius64 proof for a keccak256 pre-image circuit, plus the
// verification-key params and the phase 0-1 first Fiat-Shamir challenge, to drive
// the Solidity verifier port (phase B2 onward).
//
//   cargo +1.95.0 run --release -p binius-examples --example nonzk_dump
//
// Circuit: message+len PRIVATE witness, digest PUBLIC inout (same shape as
// preimage_zk, but the plain non-ZK prover/verifier — we port the plain verifier
// first). Phase 0-1 (public observe -> read trace root -> first sample) is
// replicated here per docs/UPSTREAM_VERIFIER_SPEC.md to capture first_challenge.

use anyhow::Result;
use binius_circuits::keccak::Keccak256;
use binius_core::verify::verify_constraints;
use binius_frontend::CircuitBuilder;
use binius_hash::StdHashSuite;
use binius_prover::{OptimalPackedB128, Prover};
use binius_transcript::{ProverTranscript, VerifierTranscript, fiat_shamir::CanSample};
use binius_verifier::{
	Verifier,
	config::{B128, StdChallenger},
};
use sha3::{Digest as _, Keccak256 as RefKeccak};

fn clog2(n: usize) -> u32 {
	if n <= 1 { 0 } else { usize::BITS - (n - 1).leading_zeros() }
}

fn main() -> Result<()> {
	let msg = b"the pre-image nobody should learn";
	let max_len = 136usize;
	let log_inv_rate = 1usize;

	// Build circuit: digest public, message+len private.
	let b = CircuitBuilder::new();
	let len = b.add_witness();
	let digest: [_; 4] = std::array::from_fn(|_| b.add_inout());
	let n_words = max_len.div_ceil(8);
	let message: Vec<_> = (0..n_words).map(|_| b.add_witness()).collect();
	let keccak = Keccak256::new(&b, len, digest, message);
	let circuit = b.build();

	let layout = circuit.constraint_system().value_vec_layout.clone();

	let mut w = circuit.new_witness_filler();
	keccak.populate_len_bytes(&mut w, msg.len());
	keccak.populate_message(&mut w, msg);
	let d: [u8; 32] = RefKeccak::digest(msg).into();
	keccak.populate_digest(&mut w, d);
	circuit.populate_wire_witness(&mut w)?;

	let cs = circuit.constraint_system().clone();
	let witness = w.into_value_vec();
	verify_constraints(&cs, &witness).map_err(|e| anyhow::anyhow!(e))?;

	let n_and = cs.n_and_constraints();
	let n_mul = cs.n_mul_constraints();
	let log_public_words = clog2(layout.offset_witness);

	// --- non-ZK prove ---
	let verifier = Verifier::<StdHashSuite>::setup(cs.clone(), log_inv_rate)?;
	let prover = Prover::<OptimalPackedB128, StdHashSuite>::setup(verifier.clone())?;
	let challenger = StdChallenger::default();
	let mut pt = ProverTranscript::new(challenger.clone());
	let public_words: Vec<u64> = witness.public().iter().map(|x| x.0).collect();
	prover.prove(witness.clone(), &mut pt)?;
	let proof = pt.finalize();

	// --- sanity: it verifies ---
	let mut vt0 = VerifierTranscript::new(challenger.clone(), proof.clone());
	verifier.verify(witness.public(), &mut vt0)?;
	vt0.finalize()?;

	// --- replicate phases 0-1 to capture the first sampled challenge ---
	let public_elems: Vec<B128> = public_words
		.chunks(2)
		.map(|c| B128::new(((c[1] as u128) << 64) | c[0] as u128))
		.collect();
	let mut vt = VerifierTranscript::new(challenger, proof.clone());
	vt.observe().write_scalar_slice(&public_elems);
	let mut root = [0u8; 32];
	vt.message().read_bytes(&mut root);
	let first_challenge: B128 = vt.sample();

	let pub_json: Vec<String> = public_words.iter().map(|x| format!("\"{}\"", x)).collect();
	println!(
		"{{\"proof_hex\":\"{}\",\"proof_len\":{},\"digest_hex\":\"{}\",\"digest_offset\":{},\"trace_root_hex\":\"{}\",\"log_public_words\":{},\"log_inv_rate\":{},\"n_and\":{},\"n_mul\":{},\"layout\":{{\"n_const\":{},\"n_inout\":{},\"n_witness\":{},\"n_internal\":{},\"offset_inout\":{},\"offset_witness\":{},\"committed_total_len\":{},\"n_scratch\":{}}},\"public_words\":[{}],\"first_challenge\":\"{}\"}}",
		hex::encode(&proof),
		proof.len(),
		hex::encode(d),
		layout.offset_inout,
		hex::encode(root),
		log_public_words,
		log_inv_rate,
		n_and,
		n_mul,
		layout.n_const,
		layout.n_inout,
		layout.n_witness,
		layout.n_internal,
		layout.offset_inout,
		layout.offset_witness,
		layout.committed_total_len,
		layout.n_scratch,
		pub_json.join(","),
		u128::from(first_challenge)
	);
	Ok(())
}
