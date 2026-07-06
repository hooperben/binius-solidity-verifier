// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Public parameters fixed by `Verifier::setup(constraint_system, log_inv_rate)`,
///         computed off-chain and embedded as immutable verifier state.
struct VerificationKey {
    uint32 logPublicWords; // log2 of the public (constants + inout) word count
    uint32 logWitnessElems; // log2 of the committed trace length in B128 elements
    uint32 logWitnessWords; // logWitnessElems + LOG_WORDS_PER_ELEM
    uint32 nAndConstraints; // BitAnd constraint count (=> log2 rounds)
    uint32 nMulConstraints; // IntMul constraint count (=> log2 rounds)
    // FRI / BaseFold params
    uint32 logInvRate; // RS code inverse rate (log2)
    uint32 logCodeLen; // logWitnessElems + logInvRate (Merkle path length)
    uint32 friArity; // constant FRI folding arity
    uint32 nTestQueries; // calculate_n_test_queries(96, logInvRate)
    // Derived round counts used to drive the phase consumers.
    uint32 logNAnd; // log2(padded BitAnd constraint count) — BitAnd sumcheck rounds
    uint32 logWordCount; // max(log2_ceil(committed_total_len), LOG_WORDS_PER_ELEM)
    uint32 logMul; // ZK only: log2(padded outer Spartan mul-constraint count)
}

/// @notice A Binius64 proof. In practice this is just the raw `VerifierTranscript`
///         byte stream; the fields below are the logical view a reader walks
///         (see VERIFIER_PLAN.md §4). Kept as `bytes` here so the scaffold reads
///         it with a cursor rather than committing to a struct layout prematurely.
struct Proof {
    bytes transcript; // the full Fiat–Shamir transcript / proof bytes
}
