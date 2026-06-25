// Dump multilinear-extension evaluations (evaluate_inplace_scalars) for fixed
// inputs, to validate the Solidity port (soundness primitive used by RingSwitch /
// IntMul phase-1 / FRI transparent checks).
//
//   cargo +1.95.0 run --release -p binius-examples --example mle_dump

use binius_math::multilinear::evaluate::evaluate_inplace_scalars;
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
	// case 1: k=3 (8 evals, 3-coord point)
	let e1: Vec<B128> = (1u128..=8).map(b).collect();
	let p1 = [b(0x11), b(0x2222), b(0x333333)];
	let r1 = evaluate_inplace_scalars(e1.clone(), &p1);

	// case 2: k=2 (4 evals)
	let e2 = vec![b(0xdeadbeef), b(0xcafe), b(0x1234567890), b(0xffffffffffffffff)];
	let p2 = [b(0x9), b(0xabcdef)];
	let r2 = evaluate_inplace_scalars(e2.clone(), &p2);

	// case 3: k=0 (1 eval, empty point) — returns evals[0]
	let e3 = vec![b(0x77)];
	let p3: [B128; 0] = [];
	let r3 = evaluate_inplace_scalars(e3.clone(), &p3);

	println!(
		"{{\"e1\":[{}],\"p1\":[{}],\"r1\":{},\"e2\":[{}],\"p2\":[{}],\"r2\":{},\"e3\":[{}],\"p3\":[{}],\"r3\":{}}}",
		arr(&e1), arr(&p1), d(r1),
		arr(&e2), arr(&p2), d(r2),
		arr(&e3), arr(&[] as &[B128]), d(r3)
	);
}
