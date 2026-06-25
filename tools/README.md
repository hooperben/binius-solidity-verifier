# tools — proving & conformance vectors

## Zero-knowledge proving (`preimage_zk.rs`)

`preimage_zk.rs` builds a keccak256 circuit where the **message + length are
private witness** and only the **digest is public**, then produces a Binius64
**zero-knowledge** proof and verifies it from the digest alone — the pre-image is
hidden. It also runs a soundness check (a tampered digest is rejected) and writes
the proof + public inputs to `out/keccak_preimage_zk.{proof.bin,public.json}`
(mirrored in [`../test/vectors/zk/`](../test/vectors/zk/) as groundwork for the
eventual on-chain ZK verifier).

It is a `binius-examples` example in the **upstream** repo
[`binius-zk/binius64`](https://github.com/binius-zk/binius64) (NOT the vendored
`third_party/binius64` snapshot, which has no prover). The upstream has the full
prover/verifier (`binius_prover`, `binius_verifier`, incl. `zk_config`).

```bash
git clone https://github.com/binius-zk/binius64
cd binius64                       # rust-toolchain pins 1.95.0 (auto-fetched)
cp /path/to/this/repo/tools/preimage_zk.rs crates/examples/examples/preimage_zk.rs
cargo run --release -p binius-examples --example preimage_zk
```

Key API (hides the witness — see `crates/examples/src/lib.rs`):
- `StdZKVerifier::setup(cs, log_inv_rate)` / `StdZKProver::setup(verifier)`
  (`ZKVerifier`/`ZKProver` from `binius_{verifier,prover}::zk_config`)
- `prover.prove(witness, &mut rng, &mut prover_transcript)` — RNG = blinding
- `verifier.verify(witness.public(), &mut verifier_transcript)` — **public inputs only**

You can also drive the stock example CLI directly (note: its message is *public*):
```bash
cargo run --release -p binius-examples --example keccak -- \
  --zk --max-len-bytes 136 --message-string "hello" -o proof.bin   # prove+verify
cargo run --release -p binius-examples --example keccak -- \
  verify proof.bin --zk --max-len-bytes 136 --message-string "hello"
```

The confirmed verifier phases (from the trace) are: **IntMul Reduction → BitAnd
Reduction → Shift Reduction → Public Input → PCS Opening** — the exact structure
`contracts/BiniusVerifier.sol` stubs, and the port target for an on-chain
witness-hiding verifier.

---

## Direct (non-succinct) conformance vectors

The end-to-end direct-verifier tests
([`test/direct-keccak.test.ts`](../test/direct-keccak.test.ts)) run against JSON
fixtures in [`test/vectors/`](../test/vectors/) that are generated from the
**real binius keccak circuit** using the vendored Rust reference.

## `gen_vector.rs`

Builds the `binius-circuits` keccak256 pre-image circuit for a message, populates
the witness, sanity-checks it with binius's own `verify_constraints`, and dumps
the constraint system + value vector as JSON.

It is a binius workspace **example**, not standalone — it depends on
`binius-core`, `binius-frontend`, `binius-circuits`, and the `binius-keccak256`
wrapper crate, which live in
[`pampalodotcom/binius-poseidon2`](https://github.com/pampalodotcom/binius-poseidon2).

### Regenerating the vectors

```bash
git clone https://github.com/pampalodotcom/binius-poseidon2
cd binius-poseidon2
cp /path/to/this/repo/tools/gen_vector.rs crates/keccak256/examples/gen_vector.rs

# the binius frontend's transitive deps (cranelift/wasmtime) need rustc >= 1.93
rustup toolchain install 1.96.0

# args: <message-as-hex> <max_len_bytes>
cargo +1.96.0 run --release -q -p binius-keccak256 --example gen_vector \
  -- 616263 136 > keccak_abc.json          # "abc"

# selector preimage: transfer(address,uint256)
cargo +1.96.0 run --release -q -p binius-keccak256 --example gen_vector \
  -- 7472616e7366657228616464726573732c75696e7432353629 136 > keccak_transfer.json
```

Copy the resulting `*.json` into `test/vectors/`.

### JSON schema

```jsonc
{
  "message_hex": "...",            // the pre-image
  "digest_hex":  "...",            // keccak256(message), 32 bytes
  "layout": { "n_const", "n_inout", "n_witness", "n_internal",
              "offset_inout", "offset_witness", "committed_total_len", "n_scratch" },
  "constants":    ["<u64>", ...],  // expected constants (vv[0..n_const]); strings to keep u64 precision
  "digest_offset": 74,             // value-vec index of the first digest word (= offset_inout)
  "digest_words": ["<u64>", ...],  // the 4 little-endian digest words
  "value_vec":    ["<u64>", ...],  // the full committed value vector (the "proof")
  "and_constraints": [ { "a": [[idx,variant,amount],...], "b": [...], "c": [...] }, ... ],
  "mul_constraints": [ { "a": [...], "b": [...], "hi": [...], "lo": [...] }, ... ]
}
```

`variant` is the `ShiftVariant` code (0 Sll, 1 Slr, 2 Sar, 3 Rotr, 4 Sll32,
5 Srl32, 6 Sra32, 7 Rotr32). u64 words are quoted strings so `JSON.parse` does
not round them past 2^53.
