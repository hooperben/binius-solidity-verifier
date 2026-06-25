// Dump the StdChallenger (Fiat-Shamir) outputs for a fixed script, to validate
// the Solidity Transcript.sol port byte-for-byte (port phase B0).
//
//   cargo +1.95.0 run --release -p binius-examples --example challenger_dump
//
// Script (must be mirrored exactly in the Solidity conformance test):
//   s0 = sample B128         (bytes 0..16 of seed)
//   s1 = sample B128         (bytes 16..32 of seed)
//   s2 = sample B128         (triggers refill -> sha256(seed))
//   observe 0x0102030405     (sample->observe injects le64(index=16))
//   s3 = sample B128
//   b0 = sample_bits(20)
//   observe 32×0xAB          (sample->observe injects le64(index=20))
//   s4 = sample B128
//   b1 = sample_bits(10)

use binius_transcript::{
	ProverTranscript,
	fiat_shamir::{CanSample, CanSampleBits},
};
use binius_verifier::config::{B128, StdChallenger};
use sha2::{Digest, Sha256};

fn hx(s: B128) -> String {
	hex::encode(u128::from(s).to_le_bytes())
}

fn main() {
	let mut t = ProverTranscript::new(StdChallenger::default());

	let s0: B128 = t.sample();
	let s1: B128 = t.sample();
	let s2: B128 = t.sample();

	let obs1: [u8; 5] = [1, 2, 3, 4, 5];
	t.observe().write_bytes(&obs1);

	let s3: B128 = t.sample();
	let b0: u32 = t.sample_bits(20);

	let obs2 = [0xABu8; 32];
	t.observe().write_bytes(&obs2);

	let s4: B128 = t.sample();
	let b1: u32 = t.sample_bits(10);

	let seed = Sha256::digest([]);
	println!(
		"{{\"seed_hex\":\"{}\",\"s0\":\"{}\",\"s1\":\"{}\",\"s2\":\"{}\",\"s3\":\"{}\",\"s4\":\"{}\",\"b0\":{},\"b1\":{},\"obs1_hex\":\"{}\",\"obs2_hex\":\"{}\"}}",
		hex::encode(seed),
		hx(s0), hx(s1), hx(s2), hx(s3), hx(s4),
		b0, b1,
		hex::encode(obs1), hex::encode(obs2)
	);
}
