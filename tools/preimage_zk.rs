// Zero-knowledge keccak256 PRE-IMAGE proof: prove "I know a message whose
// keccak256 is <digest>" while HIDING the message. Unlike the stock keccak
// example (which exposes the message as a public `inout`), here the message and
// length are PRIVATE witness wires; only the digest is public.
//
//   cargo +1.95.0 run --release -p binius-examples --example preimage_zk

use anyhow::Result;
use binius_circuits::keccak::Keccak256;
use binius_core::{verify::verify_constraints, word::Word};
use binius_examples::{StdZKProver, StdZKVerifier};
use binius_frontend::CircuitBuilder;
use binius_verifier::{
	config::StdChallenger,
	transcript::{ProverTranscript, VerifierTranscript},
};
use sha3::{Digest, Keccak256 as RefKeccak};

fn main() -> Result<()> {
	let msg = b"the pre-image nobody should learn";
	let max_len = 136usize;

	// --- build circuit: message + length PRIVATE, digest PUBLIC ---
	let b = CircuitBuilder::new();
	let len = b.add_witness(); // private
	let digest: [_; 4] = std::array::from_fn(|_| b.add_inout()); // public
	let n_words = max_len.div_ceil(8);
	let message: Vec<_> = (0..n_words).map(|_| b.add_witness()).collect(); // PRIVATE
	let keccak = Keccak256::new(&b, len, digest, message);
	let circuit = b.build();

	let off_inout = circuit.constraint_system().value_vec_layout.offset_inout;
	let off_witness = circuit.constraint_system().value_vec_layout.offset_witness;

	// --- populate witness ---
	let mut w = circuit.new_witness_filler();
	keccak.populate_len_bytes(&mut w, msg.len());
	keccak.populate_message(&mut w, msg);
	let d: [u8; 32] = RefKeccak::digest(msg).into();
	keccak.populate_digest(&mut w, d);
	circuit.populate_wire_witness(&mut w)?;

	let cs = circuit.constraint_system().clone();
	let witness = w.into_value_vec();
	verify_constraints(&cs, &witness).map_err(|e| anyhow::anyhow!(e))?;

	// The PUBLIC inputs the verifier will receive — only constants + the digest.
	let public = witness.public().to_vec();
	eprintln!(
		"digest = {}",
		hex::encode(d)
	);
	eprintln!(
		"public segment = {} words (offset_witness={}); private witness starts at {}",
		public.len(),
		off_witness,
		off_witness
	);
	eprintln!("digest occupies public words [{}..{}]", off_inout, off_inout + 4);

	// --- ZK setup ---
	let verifier = StdZKVerifier::setup(cs, 1)?;
	let prover = StdZKProver::setup(verifier.clone())?;

	// --- prove (with blinding RNG); the prover holds the secret witness ---
	let challenger = StdChallenger::default();
	let mut pt = ProverTranscript::new(challenger.clone());
	let mut rng = rand::rng();
	prover.prove(witness, &mut rng, &mut pt)?;
	let proof = pt.finalize();
	eprintln!("ZK proof: {} bytes", proof.len());

	// --- verify using ONLY the public inputs (digest); no witness in sight ---
	let mut vt = VerifierTranscript::new(challenger.clone(), proof.clone());
	verifier.verify(&public, &mut vt)?;
	vt.finalize()?;
	eprintln!("PASS: verified from the digest alone — the pre-image is hidden");

	// --- persist proof + public inputs as groundwork for the on-chain port ---
	std::fs::create_dir_all("out").ok();
	std::fs::write("out/keccak_preimage_zk.proof.bin", &proof)?;
	let public_json: Vec<String> = public.iter().map(|wd| format!("\"{}\"", wd.0)).collect();
	let sidecar = format!(
		"{{\"scheme\":\"binius64-zk\",\"hash_suite\":\"StdHashSuite(Sha256)\",\"log_inv_rate\":1,\"digest_hex\":\"{}\",\"digest_offset\":{},\"offset_witness\":{},\"proof_len\":{},\"public_words\":[{}]}}",
		hex::encode(d),
		off_inout,
		off_witness,
		proof.len(),
		public_json.join(",")
	);
	std::fs::write("out/keccak_preimage_zk.public.json", sidecar)?;
	eprintln!("wrote out/keccak_preimage_zk.proof.bin + .public.json");

	// --- soundness: a wrong public digest must be rejected ---
	let mut bad = public.clone();
	bad[off_inout] = Word(bad[off_inout].0 ^ 1); // flip one bit of the claimed digest
	let mut vt2 = VerifierTranscript::new(challenger, proof);
	let rejected = verifier.verify(&bad, &mut vt2).is_err() || vt2.finalize().is_err();
	eprintln!(
		"{}: tampered digest {}",
		if rejected { "PASS" } else { "FAIL" },
		if rejected { "rejected" } else { "ACCEPTED (BUG)" }
	);
	assert!(rejected, "tampered digest must be rejected");

	Ok(())
}
