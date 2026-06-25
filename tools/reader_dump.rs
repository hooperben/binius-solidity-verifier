// Dump a proof tape (message scalars + digest) interleaved with sampled
// challenges, to validate the Solidity transcript proof-reader (port phase B1):
// reading message bytes must consume the tape AND feed Fiat-Shamir identically.
//
//   cargo +1.95.0 run --release -p binius-examples --example reader_dump
//
// Script (mirror exactly in the Solidity test):
//   message: write 3 scalars + a 32-byte digest (0xCC..)
//   c0 = sample
//   message: write 1 more scalar
//   c1 = sample

use binius_transcript::{ProverTranscript, fiat_shamir::CanSample};
use binius_verifier::config::{B128, StdChallenger};

fn main() {
	let mut t = ProverTranscript::new(StdChallenger::default());

	let scalars = [
		B128::new(0x0102030405060708090a0b0c0d0e0f10),
		B128::new(0xdeadbeef00000000cafebabe00000000),
		B128::new(0xffffffffffffffffffffffffffffffff),
	];
	t.message().write_scalar_slice(&scalars);

	let digest = [0xCCu8; 32];
	t.message().write_bytes(&digest);

	let c0: B128 = t.sample();

	let extra = B128::new(0x99);
	t.message().write_scalar(extra);

	let c1: B128 = t.sample();

	let proof = t.finalize();

	let dec = |x: B128| u128::from(x).to_string();
	println!(
		"{{\"proof_hex\":\"{}\",\"scalars\":[\"{}\",\"{}\",\"{}\"],\"extra\":\"{}\",\"digest_hex\":\"{}\",\"c0\":\"{}\",\"c1\":\"{}\"}}",
		hex::encode(&proof),
		dec(scalars[0]), dec(scalars[1]), dec(scalars[2]),
		dec(extra),
		hex::encode(digest),
		dec(c0), dec(c1)
	);
}
