//! Reusable `kem-port` producer and consumer contract tests for [`super::Bb1Bls12_381ArkworksConcrete`] wired with `EntropyPortSubstitute`, real `concrete-hashing-ct-merkle`, and real `concrete-kdf-kmac256`.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use kem_port::call::{
    KemConsumerContractDeps, KemConsumerContractParams, KemConsumerContractPayload,
    KemProducerContractDeps, KemProducerContractParams, KemProducerContractPayload,
    run_kem_consumer_contract, run_kem_producer_contract,
};
use kem_port::declaration::KemIdentifier;

use super::test::{make_healthy_concrete_and_entropy, poll_ready};

/// Covers: CR-08, CD-08, EC-06, R01, R09, BRANCH-SETUP-SUCCESS, BRANCH-ISSUE-SUCCESS, BRANCH-REISSUE-SUCCESS, BRANCH-ENCAPSULATE-SUCCESS, BRANCH-DECAPSULATE-SUCCESS
/// Contract: `Bb1Bls12_381ArkworksConcrete` satisfies the reusable `kem-port` producer contract across `Asset` and `Entitlement` scopes.
/// Arrange: healthy concrete member wired with `EntropyPortSubstitute`, real `CtMerkle` hashing, and real `Kmac256` KDF, plus producer contract params.
/// Act:     poll `run_kem_producer_contract` to completion.
/// Assert:  contract outcome identifies `Bb1Bls12_381Arkworks` and executes both scope cases.
#[test]
fn passes_kem_port_producer_contract_across_asset_and_entitlement() {
    // Arrange
    let (concrete, _entropy) = make_healthy_concrete_and_entropy(0xB15_1238_1001);
    let declaration = concrete.declaration().member_declaration().clone();
    let deps = KemProducerContractDeps {
        member: Arc::new(concrete),
    };
    let params = KemProducerContractParams {
        declaration,
        cases_per_scope: 1,
        deterministic_seed: 0xB15_1238_1001,
    };
    let payload = KemProducerContractPayload {
        persisted_regressions: Vec::new(),
    };

    // Act
    let outcome = poll_ready(run_kem_producer_contract(&deps, params, payload))
        .expect("Bb1Bls12_381ArkworksConcrete must satisfy kem-port producer contract");

    // Assert
    assert_eq!(outcome.identifier, KemIdentifier::Bb1Bls12_381Arkworks);
    assert_eq!(outcome.executed_cases, 2);
} // passes_kem_port_producer_contract_across_asset_and_entitlement

/// Covers: CR-08, CD-08, EC-06, R01, R09, BRANCH-SETUP-RECEIPT-ACCEPTANCE-REFUSAL, BRANCH-ISSUE-RECEIPT-ACCEPTANCE-REFUSAL-RECOVERED, BRANCH-REISSUE-RECEIPT-ACCEPTANCE-OR-CD08-GRANT-REFUSAL-RECOVERED, BRANCH-ENCAPSULATE-RECEIPT-ACCEPTANCE-REFUSAL, BRANCH-DECAPSULATE-RECEIPT-ACCEPTANCE-REFUSAL
/// Contract: `Bb1Bls12_381ArkworksConcrete` satisfies the reusable `kem-port` consumer contract across refusal and recovery checks.
/// Arrange: healthy concrete member wired with `EntropyPortSubstitute`, real `CtMerkle` hashing, and real `Kmac256` KDF, plus consumer contract params.
/// Act:     poll `run_kem_consumer_contract` to completion.
/// Assert:  contract outcome identifies `Bb1Bls12_381Arkworks` and executes all five consumer checks.
#[test]
fn passes_kem_port_consumer_contract_across_asset_and_entitlement() {
    // Arrange
    let (concrete, _entropy) = make_healthy_concrete_and_entropy(0xB15_1238_1002);
    let declaration = concrete.declaration().member_declaration().clone();
    let deps = KemConsumerContractDeps {
        member: Arc::new(concrete),
    };
    let params = KemConsumerContractParams {
        declaration,
        cases_per_check: 1,
        deterministic_seed: 0xB15_1238_1002,
    };
    let payload = KemConsumerContractPayload {
        persisted_regressions: Vec::new(),
    };

    // Act
    let outcome = poll_ready(run_kem_consumer_contract(&deps, params, payload))
        .expect("Bb1Bls12_381ArkworksConcrete must satisfy kem-port consumer contract");

    // Assert
    assert_eq!(outcome.identifier, KemIdentifier::Bb1Bls12_381Arkworks);
    assert_eq!(outcome.executed_cases, 5);
} // passes_kem_port_consumer_contract_across_asset_and_entitlement
