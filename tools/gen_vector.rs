// Generate an end-to-end conformance vector for the Solidity direct verifier:
// build the keccak256 pre-image circuit for a fixed message, populate the
// witness, sanity-check it with binius's own `verify_constraints`, then dump the
// constraint system + value vector as JSON on stdout.
//
//   cargo +1.96.0 run --release -q -p binius-keccak256 --example gen_vector -- <hex_message> <max_len_bytes>
//
// Hand-rolled JSON (no serde on the third-party types). Sizes go to stderr.

use binius_core::constraint_system::{ConstraintSystem, Operand, ShiftVariant};
use binius_core::verify::verify_constraints;
use binius_frontend::CircuitBuilder;
use binius_keccak256::{build, keccak256};

fn variant_u8(v: ShiftVariant) -> u8 {
    match v {
        ShiftVariant::Sll => 0,
        ShiftVariant::Slr => 1,
        ShiftVariant::Sar => 2,
        ShiftVariant::Rotr => 3,
        ShiftVariant::Sll32 => 4,
        ShiftVariant::Srl32 => 5,
        ShiftVariant::Sra32 => 6,
        ShiftVariant::Rotr32 => 7,
    }
}

fn operand_json(op: &Operand) -> String {
    let terms: Vec<String> = op
        .iter()
        .map(|t| format!("[{},{},{}]", t.value_index.0, variant_u8(t.shift_variant), t.amount))
        .collect();
    format!("[{}]", terms.join(","))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let msg_hex = args.get(1).cloned().unwrap_or_else(|| hex::encode(b"abc"));
    let max_len: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(136);
    let message = hex::decode(&msg_hex).expect("message must be hex");

    let digest = keccak256(&message);

    // Build + populate.
    let b = CircuitBuilder::new();
    let keccak = build(&b, max_len);
    let circuit = b.build();
    let mut w = circuit.new_witness_filler();
    keccak.populate_len_bytes(&mut w, message.len());
    keccak.populate_message(&mut w, &message);
    keccak.populate_digest(&mut w, digest);
    circuit
        .populate_wire_witness(&mut w)
        .expect("witness population succeeds");

    // The 4 little-endian digest words (read by Wire before consuming the filler).
    let digest_words: Vec<u64> = (0..keccak.digest.len()).map(|i| w[keccak.digest[i]].0).collect();

    let cs: &ConstraintSystem = circuit.constraint_system();
    let vv = w.into_value_vec();

    // Sanity: binius accepts this witness.
    verify_constraints(cs, &vv).expect("reference verify_constraints must pass");

    let layout = &cs.value_vec_layout;

    // All committed words (constants + inout + witness + internal), as u64.
    let words: Vec<u64> = vv.combined_witness().iter().map(|x| x.as_u64()).collect();

    // Locate the digest inside the value vec. The digest wires are the first
    // inout allocations, so they sit at offset_inout.. — assert that holds so the
    // Solidity test can tamper them by index.
    let digest_offset = layout.offset_inout;
    for (i, dw) in digest_words.iter().enumerate() {
        assert_eq!(
            words[digest_offset + i], *dw,
            "digest word {i} not at offset_inout+{i}; value vec layout differs from assumption"
        );
    }

    // ---- sizes to stderr ----
    let n_and = cs.and_constraints.len();
    let n_mul = cs.mul_constraints.len();
    let n_terms: usize = cs
        .and_constraints
        .iter()
        .map(|c| c.a.len() + c.b.len() + c.c.len())
        .sum::<usize>()
        + cs.mul_constraints
            .iter()
            .map(|c| c.a.len() + c.b.len() + c.hi.len() + c.lo.len())
            .sum::<usize>();
    eprintln!(
        "message={} bytes  value_vec={} words  AND={}  MUL={}  total_terms={}",
        message.len(),
        words.len(),
        n_and,
        n_mul,
        n_terms
    );

    // ---- JSON to stdout ----
    let mut out = String::new();
    out.push('{');
    out.push_str(&format!("\"message_hex\":\"{}\",", hex::encode(&message)));
    out.push_str(&format!("\"digest_hex\":\"{}\",", hex::encode(digest)));
    out.push_str(&format!(
        "\"layout\":{{\"n_const\":{},\"n_inout\":{},\"n_witness\":{},\"n_internal\":{},\"offset_inout\":{},\"offset_witness\":{},\"committed_total_len\":{},\"n_scratch\":{}}},",
        layout.n_const,
        layout.n_inout,
        layout.n_witness,
        layout.n_internal,
        layout.offset_inout,
        layout.offset_witness,
        layout.committed_total_len,
        layout.n_scratch
    ));
    // u64 words are emitted as quoted strings to survive JSON.parse (which would
    // round values above 2^53 in JS). Indices/amounts stay bare numbers.
    out.push_str(&format!(
        "\"constants\":[{}],",
        cs.constants.iter().map(|c| format!("\"{}\"", c.as_u64())).collect::<Vec<_>>().join(",")
    ));
    out.push_str(&format!("\"digest_offset\":{},", digest_offset));
    out.push_str(&format!(
        "\"digest_words\":[{}],",
        digest_words.iter().map(|x| format!("\"{}\"", x)).collect::<Vec<_>>().join(",")
    ));
    out.push_str(&format!(
        "\"value_vec\":[{}],",
        words.iter().map(|x| format!("\"{}\"", x)).collect::<Vec<_>>().join(",")
    ));
    out.push_str("\"and_constraints\":[");
    out.push_str(
        &cs.and_constraints
            .iter()
            .map(|c| {
                format!(
                    "{{\"a\":{},\"b\":{},\"c\":{}}}",
                    operand_json(&c.a),
                    operand_json(&c.b),
                    operand_json(&c.c)
                )
            })
            .collect::<Vec<_>>()
            .join(","),
    );
    out.push_str("],\"mul_constraints\":[");
    out.push_str(
        &cs.mul_constraints
            .iter()
            .map(|c| {
                format!(
                    "{{\"a\":{},\"b\":{},\"hi\":{},\"lo\":{}}}",
                    operand_json(&c.a),
                    operand_json(&c.b),
                    operand_json(&c.hi),
                    operand_json(&c.lo)
                )
            })
            .collect::<Vec<_>>()
            .join(","),
    );
    out.push_str("]}");

    println!("{}", out);
}
