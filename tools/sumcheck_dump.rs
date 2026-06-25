// Dump sumcheck + mlecheck round reductions computed by the REAL upstream
// RoundProof::recover / RoundCoeffs::evaluate, to validate Solidity Sumcheck.sol
// (port phase C0). Challenges/alphas are supplied directly (FS sampling is
// already validated in B0/B1) to isolate the round math.
//
//   cargo +1.95.0 run --release -p binius-examples --example sumcheck_dump

use binius_ip::mlecheck::RoundProof as MProof;
use binius_ip::sumcheck::{RoundCoeffs, RoundProof as SProof};
use binius_verifier::config::B128;

fn b(x: u128) -> B128 {
	B128::new(x)
}
fn d(x: B128) -> String {
	format!("\"{}\"", u128::from(x))
}
fn arr(v: &[B128]) -> String {
	v.iter().map(|x| d(*x)).collect::<Vec<_>>().join(",")
}

fn main() {
	// ---- sumcheck: degree 2, 3 rounds ----
	let sc_init = b(0x0123456789abcdef0123456789abcdef);
	let sc_recv: Vec<Vec<B128>> = vec![
		vec![b(0x11), b(0x2222)],
		vec![b(0xdeadbeef), b(0xcafe)],
		vec![b(0xa5a5a5a5a5a5), b(0x100000001)],
	];
	let sc_ch = [b(0x77), b(0x9999), b(0xfedcba98)];
	let mut sum = sc_init;
	let mut sc_sums = vec![d(sum)];
	for (recv, ch) in sc_recv.iter().zip(sc_ch.iter()) {
		let rc = SProof(RoundCoeffs(recv.clone())).recover(sum);
		sum = rc.evaluate(*ch);
		sc_sums.push(d(sum));
	}

	// ---- mlecheck: degree 2, 3 rounds (alpha = eval-point coordinate per round) ----
	let mc_init = b(0xfeedface0000000011112222333344);
	let mc_alpha = [b(0x3), b(0x55), b(0xabcdef)];
	let mc_recv: Vec<Vec<B128>> = vec![
		vec![b(0x42), b(0x4242)],
		vec![b(0x1337c0de), b(0x99)],
		vec![b(0xbbbbbbbb), b(0x7)],
	];
	let mc_ch = [b(0x5), b(0x8888), b(0x123456789a)];
	let mut eval = mc_init;
	let mut mc_evals = vec![d(eval)];
	for ((alpha, recv), ch) in mc_alpha.iter().zip(mc_recv.iter()).zip(mc_ch.iter()) {
		let rc = MProof(RoundCoeffs(recv.clone())).recover(eval, *alpha);
		eval = rc.evaluate(*ch);
		mc_evals.push(d(eval));
	}

	println!(
		"{{\"sc_init\":{},\"sc_recv\":[[{}],[{}],[{}]],\"sc_ch\":[{}],\"sc_sums\":[{}],\"mc_init\":{},\"mc_alpha\":[{}],\"mc_recv\":[[{}],[{}],[{}]],\"mc_ch\":[{}],\"mc_evals\":[{}]}}",
		d(sc_init),
		arr(&sc_recv[0]), arr(&sc_recv[1]), arr(&sc_recv[2]),
		arr(&sc_ch),
		sc_sums.join(","),
		d(mc_init),
		arr(&mc_alpha),
		arr(&mc_recv[0]), arr(&mc_recv[1]), arr(&mc_recv[2]),
		arr(&mc_ch),
		mc_evals.join(",")
	);
}
