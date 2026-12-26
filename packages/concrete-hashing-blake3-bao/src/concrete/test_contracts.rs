//! Contract verification suite running the reusable `hashing-port` producer and consumer contract
//! test runners against a constructed `BLAKE3`/`Bao` [`hashing_port::call::HashingCallMember`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use hashing_port::call::{
    HashingConsumerContractDeps, HashingConsumerContractParams, HashingConsumerContractPayload,
    HashingProducerContractDeps, HashingProducerContractParams, HashingProducerContractPayload,
    run_hashing_consumer_contract, run_hashing_producer_contract,
};

use super::test::build_test_member;

/// Covers: CR-02@v2, CR-11, BRANCH-CONSTRUCT-BLAKE3-BAO-HASHING@v2, BRANCH-INVOKE-COMMIT-MERKLE-SUCCESS@v2, BRANCH-INVOKE-EXTRACT-VERIFIED-SLICE-SUCCESS@v2, BRANCH-INVOKE-VERIFY-SLICE-PROOF-SUCCESS@v2, BRANCH-INVOKE-ANSWER-CUSTODY-CHALLENGE-SUCCESS@v2, BRANCH-INVOKE-AUDIT-CUSTODY-RESPONSE-SUCCESS@v2, BRANCH-INVOKE-DIGEST-BYTES64-SUCCESS@v2, BRANCH-INVOKE-EXPAND-XOF-SUCCESS@v2
/// Contract: constructed Blake3Bao HashingCallMember passes run_hashing_producer_contract across every accepted Merkle, slice, custody-challenge, digest, and XOF operation.
/// Arrange: HashingCallMember from construct_blake3_bao_hashing and deterministic ChaCha seed.
/// Act: run run_hashing_producer_contract with generated_cases_per_operation == 2.
/// Assert: returns Ok with non-zero verified cases covering all accepted operations.
#[test]
fn concrete_passes_hashing_port_producer_contract_runner() {
    // Arrange
    let member = build_test_member();
    let deps = HashingProducerContractDeps {
        declaration: member.declaration,
        port: member.port,
    };
    let params = HashingProducerContractParams {
        seed: [0x3B_u8; 32],
        generated_cases_per_operation: 2,
    };
    let payload = HashingProducerContractPayload {
        regression_cases: Vec::new(),
    };

    // Act
    let result = run_hashing_producer_contract(&deps, params, payload)
        .expect("Blake3Bao hashing concrete must pass hashing-port producer contract");

    // Assert
    assert!(result.cases_verified >= 10);
} // concrete_passes_hashing_port_producer_contract_runner

/// Covers: CR-02@v2, CR-11, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED@v2, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-MEMBER-REFUSAL@v2, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-FORM-REFUSAL@v2, BRANCH-INVOKE-DECODE-RECEIPT-REFUSAL@v2, BRANCH-INVOKE-EXTRACT-VERIFIED-SLICE-REFUSAL@v2, BRANCH-INVOKE-VERIFY-SLICE-PROOF-REFUSAL@v2, BRANCH-INVOKE-ANSWER-CUSTODY-CHALLENGE-REFUSAL@v2, BRANCH-INVOKE-AUDIT-CUSTODY-RESPONSE-REFUSAL@v2
/// Contract: constructed Blake3Bao HashingCallMember passes run_hashing_consumer_contract across accepted forms, unaccepted descriptors, declared bounds, malformed/corrupted receipts, ResumeByKey, and single-use recovery.
/// Arrange: HashingCallMember from construct_blake3_bao_hashing and deterministic ChaCha seed.
/// Act: run run_hashing_consumer_contract with generated_cases_per_check == 2.
/// Assert: returns Ok with non-zero verified cases across all consumer contract checks.
#[test]
fn concrete_passes_hashing_port_consumer_contract_runner() {
    // Arrange
    let member = build_test_member();
    let deps = HashingConsumerContractDeps {
        declaration: member.declaration,
        port: member.port,
    };
    let params = HashingConsumerContractParams {
        seed: [0xC4_u8; 32],
        generated_cases_per_check: 2,
    };
    let payload = HashingConsumerContractPayload {
        regression_cases: Vec::new(),
    };

    // Act
    let result = run_hashing_consumer_contract(&deps, params, payload)
        .expect("Blake3Bao hashing concrete must pass hashing-port consumer contract");

    // Assert
    assert!(result.cases_verified >= 10);
} // concrete_passes_hashing_port_consumer_contract_runner
