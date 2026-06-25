// Dump BinaryField128bGhash (B128) products + inverse for fixed inputs, to check
// the Solidity GF128.sol representation byte-for-byte (port prerequisite for C–G).
//
//   cargo +1.95.0 run --release -p binius-examples --example gf128_dump
//
// Values are the raw u128 (the field element's internal representation, which is
// also its 16-byte-LE wire encoding) as decimal strings.

use binius_field::Field;
use binius_field::arithmetic_traits::InvertOrZero;
use binius_verifier::config::B128;

fn d(x: u128) -> String {
	x.to_string()
}

fn main() {
	let a: u128 = 0x0123456789abcdeffedcba9876543210;
	let b: u128 = 0xdeadbeefcafebabe1337c0de0badf00d;
	let c: u128 = 0xa5a5a5a5a5a5a5a55a5a5a5a5a5a5a5a;

	let one = u128::from(B128::ONE);
	let ab = u128::from(B128::new(a) * B128::new(b));
	let ac = u128::from(B128::new(a) * B128::new(c));
	let a2 = u128::from(B128::new(a) * B128::new(a));
	let inv_a = u128::from(B128::new(a).invert_or_zero());
	// X^1 * X^1 — tells us if bit i == coeff of X^i in this representation.
	let two_sq = u128::from(B128::new(2) * B128::new(2));

	println!(
		"{{\"a\":\"{}\",\"b\":\"{}\",\"c\":\"{}\",\"one\":\"{}\",\"ab\":\"{}\",\"ac\":\"{}\",\"a2\":\"{}\",\"inv_a\":\"{}\",\"two_sq\":\"{}\"}}",
		d(a), d(b), d(c), d(one), d(ab), d(ac), d(a2), d(inv_a), d(two_sq)
	);
}
