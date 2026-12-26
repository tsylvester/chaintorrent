//! In-package contract test proving `run_delivery_proof_consumer_contract` across all seven `DeliveryProofIdentifier` members with chronological persisted regression replay.

#![allow(clippy::expect_used)]

use crate::declaration::{DeliveryProofIdentifier, DeliveryProofInputSlot};

use super::{
    DeliveryProofConsumerContractDepsOverrides, DeliveryProofConsumerContractParamsOverrides,
    DeliveryProofConsumerContractPayloadOverrides, DeliveryProofContractRegressionCaseOverrides,
    build_delivery_proof_consumer_contract_deps, build_delivery_proof_consumer_contract_params,
    build_delivery_proof_consumer_contract_payload, build_delivery_proof_contract_regression_case,
    run_delivery_proof_consumer_contract,
};

/// Covers: CD-01@v3, CD-02@v3, CR-09@v3, BRANCH-CONSUMER-CONTRACT-RUNNER-SUCCESS
/// Contract: run_delivery_proof_consumer_contract replays chronological valid and negative persisted regressions and verifies accepted forms, closed unaccepted-descriptor refusals, exact wrapper byte-bound extremes, and malformed-encoding / cross-slot ValueRefusal with single-use input recovery across all seven DeliveryProofIdentifier members.
/// Arrange: canonical build_delivery_proof_consumer_contract_deps and chronological valid + corrupted persisted regressions across all seven DeliveryProofIdentifier::ALL variants.
/// Act: invoke run_delivery_proof_consumer_contract for each member with cases_per_check = 1.
/// Assert: every member returns Ok(DeliveryProofConsumerContractSuccessReturn) with replayed_regressions == 2 and positive counts across accepted_cases_verified, unaccepted_variants_refused, boundary_cases_verified, and malformed_cases_refused.
#[test]
fn consumer_contract_runner_succeeds_across_all_seven_members_with_regression_replay() {
    // Arrange
    let deps = build_delivery_proof_consumer_contract_deps(
        DeliveryProofConsumerContractDepsOverrides::default(),
    );

    // Act
    let mut outcomes = Vec::with_capacity(DeliveryProofIdentifier::ALL.len());
    for identifier in DeliveryProofIdentifier::ALL {
        let valid_reg = build_delivery_proof_contract_regression_case(
            DeliveryProofContractRegressionCaseOverrides {
                identifier: Some(identifier),
                plan_params: None,
                sample_seed: Some(0_u64),
                corrupted_slot: Some(None),
            },
        );
        let corrupted_reg = build_delivery_proof_contract_regression_case(
            DeliveryProofContractRegressionCaseOverrides {
                identifier: Some(identifier),
                plan_params: None,
                sample_seed: Some(1_u64),
                corrupted_slot: Some(Some(DeliveryProofInputSlot::ParameterSet)),
            },
        );
        let payload = build_delivery_proof_consumer_contract_payload(
            DeliveryProofConsumerContractPayloadOverrides {
                persisted_regressions: Some(vec![valid_reg, corrupted_reg]),
            },
        );
        let params = build_delivery_proof_consumer_contract_params(
            DeliveryProofConsumerContractParamsOverrides {
                identifier: Some(identifier),
                cases_per_check: Some(1_u32),
                deterministic_seed: Some(0xBEEF_0002_u64),
            },
        );
        let outcome = run_delivery_proof_consumer_contract(&deps, params, payload)
            .expect("canonical reference port passes consumer contract for every member");
        outcomes.push((identifier, outcome));
    }

    // Assert
    for (identifier, outcome) in outcomes {
        assert_eq!(outcome.identifier, identifier);
        assert_eq!(outcome.replayed_regressions, 2);
        assert!(outcome.accepted_cases_verified >= 1);
        assert!(outcome.unaccepted_variants_refused >= 1);
        assert!(outcome.boundary_cases_verified >= 1);
        assert_eq!(outcome.malformed_cases_refused, 1);
    }
} // consumer_contract_runner_succeeds_across_all_seven_members_with_regression_replay
