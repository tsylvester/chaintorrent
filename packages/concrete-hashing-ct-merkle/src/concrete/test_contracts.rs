//! Contract verification suite running the reusable `hashing-port` producer and consumer contract test runners
//! against a real [`super::CtMerkleHashingConcrete`] instance.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::sync::Arc;

use hashing_port::call::{
    HashingConsumerContractDeps, HashingConsumerContractParams, HashingConsumerContractPayload,
    HashingProducerContractDeps, HashingProducerContractParams, HashingProducerContractPayload,
    run_hashing_consumer_contract, run_hashing_producer_contract,
};
use hashing_port::port::SharedHashingPort;

use super::build_ct_merkle_hashing_concrete;

/// Covers: CR-02@v2, CR-11, EC-02, SW-04, BRANCH-COMMIT-MERKLE-ABSENT-SUCCESS@v2, BRANCH-COMMIT-MERKLE-TREE-SUCCESS@v2, BRANCH-EXTRACT-SLICE-SUCCESS@v2, BRANCH-VERIFY-SLICE-SUCCESS@v2, BRANCH-ANSWER-CHALLENGE-WITH-OUTBOARD-SUCCESS@v2, BRANCH-ANSWER-CHALLENGE-DERIVED-OUTBOARD-SUCCESS@v2, BRANCH-AUDIT-CHALLENGE-SUCCESS@v2, BRANCH-DIGEST-BYTES64-PUBLIC-OR-SECRET-SUCCESS@v2, BRANCH-DIGEST-BYTES64-SINGLE-USE-COMMIT-SUCCESS@v2, BRANCH-EXPAND-XOF-PUBLIC-OR-SECRET-SUCCESS@v2, BRANCH-EXPAND-XOF-SINGLE-USE-COMMIT-SUCCESS@v2
/// Contract: CtMerkleHashingConcrete satisfies the full hashing-port reusable producer contract runner across every accepted Merkle, slice, custody-challenge, digest, and XOF operation.
/// Arrange: real CtMerkleHashingConcrete behind SharedHashingPort paired with its static HashingMemberDeclaration and deterministic ChaCha seed.
/// Act: execute run_hashing_producer_contract with generated_cases_per_operation == 1.
/// Assert: run_hashing_producer_contract returns Ok with non-zero verified cases covering all seven accepted operations.
#[test]
fn concrete_passes_hashing_port_producer_contract_runner() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let declaration = concrete.member_declaration().clone();
    let port: SharedHashingPort = Arc::new(concrete);
    let deps = HashingProducerContractDeps { declaration, port };
    let params = HashingProducerContractParams {
        seed: [0x51_u8; 32],
        generated_cases_per_operation: 1,
    };
    let payload = HashingProducerContractPayload {
        regression_cases: Vec::new(),
    };

    // Act
    let result = run_hashing_producer_contract(&deps, params, payload)
        .expect("CtMerkleHashingConcrete must pass hashing-port producer contract");

    // Assert
    assert!(result.cases_verified >= 10);
} // concrete_passes_hashing_port_producer_contract_runner

/// Covers: CR-02@v2, CR-11, EC-02, SW-04, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-REFUSED@v2, BRANCH-COMMIT-MERKLE-RECEIPT-OR-ENGINE-REFUSED@v2, BRANCH-EXTRACT-SLICE-RECEIPT-OR-ENGINE-REFUSED@v2, BRANCH-VERIFY-SLICE-RECEIPT-BOUND-OR-ENGINE-REFUSED@v2, BRANCH-ANSWER-CHALLENGE-RECEIPT-OR-ENGINE-REFUSED@v2, BRANCH-AUDIT-CHALLENGE-RECEIPT-OR-ENGINE-REFUSED@v2, BRANCH-DIGEST-BYTES64-RECEIPT-OR-ENGINE-REFUSED@v2, BRANCH-EXPAND-XOF-RECEIPT-OR-ENGINE-REFUSED@v2
/// Contract: CtMerkleHashingConcrete satisfies the full hashing-port reusable consumer contract runner across accepted forms, unaccepted descriptors, declared byte bounds, malformed/corrupted receipts, ResumeByKey, and single-use recovery.
/// Arrange: real CtMerkleHashingConcrete behind SharedHashingPort paired with its static HashingMemberDeclaration and deterministic ChaCha seed.
/// Act: execute run_hashing_consumer_contract with generated_cases_per_check == 1.
/// Assert: run_hashing_consumer_contract returns Ok with non-zero verified cases across all consumer contract checks.
#[test]
fn concrete_passes_hashing_port_consumer_contract_runner() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let declaration = concrete.member_declaration().clone();
    let port: SharedHashingPort = Arc::new(concrete);
    let deps = HashingConsumerContractDeps { declaration, port };
    let params = HashingConsumerContractParams {
        seed: [0xA7_u8; 32],
        generated_cases_per_check: 1,
    };
    let payload = HashingConsumerContractPayload {
        regression_cases: Vec::new(),
    };

    // Act
    let result = run_hashing_consumer_contract(&deps, params, payload)
        .expect("CtMerkleHashingConcrete must pass hashing-port consumer contract");

    // Assert
    assert!(result.cases_verified >= 10);
} // concrete_passes_hashing_port_consumer_contract_runner
