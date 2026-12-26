//! Unit tests covering every branch of [`super::run_consumption_stage_consumer_contract`].

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;

use crate::acceptance::ConsumptionStageCompositionRefusal;
use crate::declaration::{
    ConsumptionInputSlot, ConsumptionOperationKind, ConsumptionStageIdentifier,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    build_consumption_stage_member_declaration,
};
use crate::error::{ConsumptionStageDisposition, ConsumptionStageRefusalDetail};

use super::interface_contract::{
    ConsumptionStageContractCheck, ConsumptionStageContractError, MAX_CONTRACT_SAMPLES_PER_SLOT,
    MIN_CONTRACT_SAMPLES_PER_SLOT,
};
use super::mock::{
    ConsumptionStageCallDepsOverrides, ConsumptionStageConsumerContractParamsOverrides,
    ConsumptionStageConsumerContractPayloadOverrides, ConsumptionStageContractDepsOverrides,
    build_consumption_stage_call_deps, build_consumption_stage_consumer_contract_params,
    build_consumption_stage_consumer_contract_payload, build_consumption_stage_contract_deps,
    build_consumption_stage_producer_case,
};
use super::run_consumption_stage_consumer_contract;
use super::test_support_port::{
    PortFaultMode, ReferenceConsumptionStagePort, block_on_future, make_deps_with_port,
};

/// Covers: EC-03@v3, XA-10@v3, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-COVERAGE
/// Contract: run_consumption_stage_consumer_contract refuses out-of-range sample budgets, empty accepted cases, incomplete operation coverage, missing baseline_unwrap, and unadmitted baseline_unwrap (with Error::source()).
/// Arrange: conforming member alongside invalid sample counts (0 and 65), empty accepted_cases, partial coverage, None baseline_unwrap, and restricted declaration rejecting baseline_unwrap.
/// Act: run run_consumption_stage_consumer_contract on each invalid input.
/// Assert: each run resolves to its exact ConsumptionStageContractError variant and ConsumerBaselineRejectedByAcceptance exposes Some(source).
#[test]
fn consumer_contract_refuses_invalid_params_coverage_and_unadmitted_baseline() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_conforming());
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );

    // Act
    let zero_samples = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        build_consumption_stage_consumer_contract_params(
            ConsumptionStageConsumerContractParamsOverrides {
                malformed_samples_per_slot: Some(0),
                ..Default::default()
            },
        ),
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));
    let over_samples = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        build_consumption_stage_consumer_contract_params(
            ConsumptionStageConsumerContractParamsOverrides {
                malformed_samples_per_slot: Some(MAX_CONTRACT_SAMPLES_PER_SLOT + 1),
                ..Default::default()
            },
        ),
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));
    let empty_cases = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        build_consumption_stage_consumer_contract_params(Default::default()),
        build_consumption_stage_consumer_contract_payload(
            ConsumptionStageConsumerContractPayloadOverrides {
                accepted_cases: Some(Vec::new()),
                ..Default::default()
            },
        ),
    ));
    let partial_cov = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        build_consumption_stage_consumer_contract_params(Default::default()),
        build_consumption_stage_consumer_contract_payload(
            ConsumptionStageConsumerContractPayloadOverrides {
                accepted_cases: Some(vec![build_consumption_stage_producer_case(
                    Default::default(),
                )]),
                ..Default::default()
            },
        ),
    ));
    let missing_base = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        build_consumption_stage_consumer_contract_params(Default::default()),
        build_consumption_stage_consumer_contract_payload(
            ConsumptionStageConsumerContractPayloadOverrides {
                baseline_unwrap: Some(None),
                ..Default::default()
            },
        ),
    ));
    let restricted_decl = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides {
            accepted_hash_card_forms: Some(BTreeSet::from([
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            ])),
            ..Default::default()
        },
    );
    let restricted_deps = build_consumption_stage_contract_deps(
        &call_deps,
        &restricted_decl,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let rejected_base = block_on_future(run_consumption_stage_consumer_contract(
        &restricted_deps,
        build_consumption_stage_consumer_contract_params(Default::default()),
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        zero_samples,
        Err(ConsumptionStageContractError::InvalidSampleCount {
            actual_samples: 0,
            min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
            max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
        })
    );
    assert_eq!(
        over_samples,
        Err(ConsumptionStageContractError::InvalidSampleCount {
            actual_samples: MAX_CONTRACT_SAMPLES_PER_SLOT + 1,
            min_samples: MIN_CONTRACT_SAMPLES_PER_SLOT,
            max_samples: MAX_CONTRACT_SAMPLES_PER_SLOT,
        })
    );
    assert_eq!(
        empty_cases,
        Err(ConsumptionStageContractError::EmptyContractCases)
    );
    assert_eq!(
        partial_cov,
        Err(
            ConsumptionStageContractError::MissingAcceptedOperationCoverage {
                missing_operation: ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup,
            }
        )
    );
    assert_eq!(
        missing_base,
        Err(ConsumptionStageContractError::MissingBaselineUnwrapForConsumerContract)
    );
    let expected_refusal = ConsumptionStageCompositionRefusal::HashCardFormNotAccepted {
        form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
    };
    let base_err = rejected_base.expect_err("unadmitted baseline must fail");
    assert_eq!(
        base_err,
        ConsumptionStageContractError::ConsumerBaselineRejectedByAcceptance {
            refusal: expected_refusal.clone(),
        }
    );
    assert_eq!(
        base_err
            .source()
            .and_then(|s| s.downcast_ref::<ConsumptionStageCompositionRefusal>()),
        Some(&expected_refusal)
    );
} // consumer_contract_refuses_invalid_params_coverage_and_unadmitted_baseline

/// Covers: EC-03@v3, BRANCH-CONSUMER-CONTRACT-UNSELECTED-IDENTIFIER
/// Contract: run_consumption_stage_consumer_contract refuses running against an unregistered member identifier.
/// Arrange: empty ConsumptionStageCallDeps with valid params and payload.
/// Act: invoke run_consumption_stage_consumer_contract.
/// Assert: resolves to Err(UnselectedContractIdentifier { identifier: ReadPath }).
#[test]
fn consumer_contract_refuses_unselected_identifier() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = build_consumption_stage_call_deps(ConsumptionStageCallDepsOverrides::default());
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );

    // Act
    let res = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        build_consumption_stage_consumer_contract_params(
            ConsumptionStageConsumerContractParamsOverrides {
                identifier: Some(ConsumptionStageIdentifier::ReadPath),
                seed: Some(42),
                malformed_samples_per_slot: Some(1),
            },
        ),
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        res,
        Err(
            ConsumptionStageContractError::UnselectedContractIdentifier {
                identifier: ConsumptionStageIdentifier::ReadPath,
            }
        )
    );
} // consumer_contract_refuses_unselected_identifier

/// Covers: EC-03@v3, XA-06@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-CASE-FAILED
/// Contract: run_consumption_stage_consumer_contract reports ConsumerAcceptedCaseFailed when an accepted case fails call_consumption_stage.
/// Arrange: FailAcceptedCaseWithRefusal port and valid consumer payload.
/// Act: invoke run_consumption_stage_consumer_contract.
/// Assert: resolves to Err(ConsumerAcceptedCaseFailed { case_index: 0, disposition: PreEffectFailure, .. }).
#[test]
fn consumer_contract_reports_accepted_case_failure() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::FailAcceptedCaseWithRefusal,
    ));
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );

    // Act
    let res = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        build_consumption_stage_consumer_contract_params(Default::default()),
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        res,
        Err(ConsumptionStageContractError::ConsumerAcceptedCaseFailed {
            case_index: 0,
            disposition: ConsumptionStageDisposition::PreEffectFailure,
            refusal_detail: Some(ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ConsumptionInputSlot::AttemptContext,
            }),
            has_member_source: false,
        })
    );
} // consumer_contract_reports_accepted_case_failure

/// Covers: EC-04@v3, EC-06@v3, EC-07@v3, CR-01@v3, CR-04@v3, CR-08@v3, BRANCH-CONSUMER-CONTRACT-MALFORMED-ENCODING-VIOLATION
/// Contract: run_consumption_stage_consumer_contract fails closed with MalformedEncodingAccepted or MalformedEncodingWrongDisposition when a malformed-encoding probe succeeds or returns a non-ValueRefusal disposition.
/// Arrange: AcceptMalformedEncoding port and MalformedEncodingWrongDisposition port.
/// Act: run run_consumption_stage_consumer_contract against both faulty ports.
/// Assert: first resolves to Err(MalformedEncodingAccepted { .. }) and second resolves to Err(MalformedEncodingWrongDisposition { actual_disposition: PreEffectFailure, .. }).
#[test]
fn consumer_contract_detects_malformed_encoding_acceptance_and_wrong_disposition() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let deps_accept_call = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::AcceptMalformedEncoding,
    ));
    let deps_wrong_disp_call = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::MalformedEncodingWrongDisposition,
    ));
    let deps_accept = build_consumption_stage_contract_deps(
        &deps_accept_call,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let deps_wrong_disp = build_consumption_stage_contract_deps(
        &deps_wrong_disp_call,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_consumer_contract_params(Default::default());

    // Act
    let res_accept = block_on_future(run_consumption_stage_consumer_contract(
        &deps_accept,
        params,
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));
    let res_wrong = block_on_future(run_consumption_stage_consumer_contract(
        &deps_wrong_disp,
        params,
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        res_accept,
        Err(ConsumptionStageContractError::MalformedEncodingAccepted {
            slot: ConsumptionInputSlot::AttemptContext,
            sample_index: 0,
        })
    );
    assert_eq!(
        res_wrong,
        Err(
            ConsumptionStageContractError::MalformedEncodingWrongDisposition {
                slot: ConsumptionInputSlot::AttemptContext,
                sample_index: 0,
                actual_disposition: ConsumptionStageDisposition::PreEffectFailure,
            }
        )
    );
} // consumer_contract_detects_malformed_encoding_acceptance_and_wrong_disposition

/// Covers: CR-07@v3, EC-08@v3, BRANCH-CONSUMER-CONTRACT-SINGLE-USE-RECOVERY-VIOLATION
/// Contract: run_consumption_stage_consumer_contract detects dropped or altered MemoryOnly single-use decrypt inputs on ValueRefusal via constant-time equality.
/// Arrange: DropRecoveredSingleUseOnRefusal port and MutateRecoveredSingleUseOnRefusal port.
/// Act: run run_consumption_stage_consumer_contract against both faulty ports.
/// Assert: both resolve to Err(SingleUseMoveRecoveryViolation { .. }).
#[test]
fn consumer_contract_detects_dropped_and_mutated_single_use_move_recovery() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let deps_drop_call = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::DropRecoveredSingleUseOnRefusal,
    ));
    let deps_mut_call = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::MutateRecoveredSingleUseOnRefusal,
    ));
    let deps_drop = build_consumption_stage_contract_deps(
        &deps_drop_call,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let deps_mut = build_consumption_stage_contract_deps(
        &deps_mut_call,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_consumer_contract_params(Default::default());

    // Act
    let res_drop = block_on_future(run_consumption_stage_consumer_contract(
        &deps_drop,
        params,
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));
    let res_mut = block_on_future(run_consumption_stage_consumer_contract(
        &deps_mut,
        params,
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        res_drop,
        Err(
            ConsumptionStageContractError::SingleUseMoveRecoveryViolation {
                slot: ConsumptionInputSlot::AttemptContext,
                expected_count: 1,
                actual_count: 0,
            }
        )
    );
    assert_eq!(
        res_mut,
        Err(
            ConsumptionStageContractError::SingleUseMoveRecoveryViolation {
                slot: ConsumptionInputSlot::AttemptContext,
                expected_count: 1,
                actual_count: 1,
            }
        )
    );
} // consumer_contract_detects_dropped_and_mutated_single_use_move_recovery

/// Covers: EC-03@v3, EC-06@v3, CR-04@v3, BRANCH-CONSUMER-CONTRACT-OPERATION-MISMATCH-OR-PAIRWISE-VIOLATION
/// Contract: run_consumption_stage_consumer_contract fails closed with OperationMismatchOrPairwiseAccepted when a member accepts a Q17g pairwise envelope probe.
/// Arrange: AcceptPairwiseEnvelope port with valid consumer payload.
/// Act: invoke run_consumption_stage_consumer_contract.
/// Assert: resolves to Err(OperationMismatchOrPairwiseAccepted { slot: ConsumptionInputSlot::Envelope }).
#[test]
fn consumer_contract_detects_pairwise_envelope_acceptance() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::AcceptPairwiseEnvelope,
    ));
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_consumer_contract_params(Default::default());

    // Act
    let res = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        params,
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        res,
        Err(
            ConsumptionStageContractError::OperationMismatchOrPairwiseAccepted {
                slot: ConsumptionInputSlot::Envelope,
            }
        )
    );
} // consumer_contract_detects_pairwise_envelope_acceptance

/// Covers: CR-07@v3, EC-08@v3, BRANCH-CONSUMER-CONTRACT-DIAGNOSTIC-SECRET-LEAK
/// Contract: run_consumption_stage_consumer_contract detects raw MemoryOnly single-use secret bytes leaked in error Debug/Display diagnostics.
/// Arrange: LeakSecretInErrorDisplay port with valid consumer payload.
/// Act: invoke run_consumption_stage_consumer_contract.
/// Assert: resolves to Err(DiagnosticSecretLeakDetected { check: ConsumerSingleUseMoveRecovery }).
#[test]
fn consumer_contract_detects_diagnostic_secret_leak() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(Default::default());
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::LeakSecretInErrorDisplay,
    ));
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_consumer_contract_params(Default::default());

    // Act
    let res = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        params,
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ));

    // Assert
    assert_eq!(
        res,
        Err(
            ConsumptionStageContractError::DiagnosticSecretLeakDetected {
                check: ConsumptionStageContractCheck::ConsumerSingleUseMoveRecovery,
            }
        )
    );
} // consumer_contract_detects_diagnostic_secret_leak

/// Covers: EC-03@v3, EC-04@v3, EC-05@v3, EC-06@v3, EC-07@v3, EC-08@v3, CR-01@v3, CR-04@v3, CR-07@v3, CR-08@v3, XA-06@v3, XA-10@v3, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-VARIANT-VIOLATION, BRANCH-CONSUMER-CONTRACT-BOUND-ENFORCEMENT-VIOLATION, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_consumption_stage_consumer_contract verifies accepted cases, unaccepted closed descriptor refusals, declared bound admittance and refusal, seeded malformed-encoding refusals across all slots, operation-mismatch and Q17g pairwise refusals, and constant-time single-use move recovery deterministically.
/// Arrange: conforming ReferenceConsumptionStagePort and a tight-bound declaration (forcing unaccepted variants across multiple closed sets and strict interior policy bounds) paired with a deterministic seed.
/// Act: execute run_consumption_stage_consumer_contract twice with the same seed.
/// Assert: both runs return identical Ok summaries with accepted_cases_verified == 3 and non-zero tallies across unaccepted_variants_refused, bound_checks_verified, malformed_samples_refused, and single_use_recoveries_verified.
#[test]
fn consumer_contract_succeeds_deterministically_across_all_probes_and_bounds() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides {
            min_quorum_configured_nodes: Some(3),
            min_quorum_required_agreements: Some(2),
            max_freshness_window_seconds: Some(600),
            max_pending_settlement_attempts: Some(16),
            max_batch_size: Some(64),
            ..Default::default()
        },
    );
    let call_deps = make_deps_with_port(ReferenceConsumptionStagePort::new_with_fault(
        declaration.clone(),
        PortFaultMode::None,
    ));
    let deps = build_consumption_stage_contract_deps(
        &call_deps,
        &declaration,
        ConsumptionStageContractDepsOverrides::default(),
    );
    let params = build_consumption_stage_consumer_contract_params(
        ConsumptionStageConsumerContractParamsOverrides {
            seed: Some(0x1234_5678_9ABC_DEF0_u64),
            malformed_samples_per_slot: Some(2),
            ..Default::default()
        },
    );

    // Act
    let first = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        params,
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ))
    .expect("conforming member must pass consumer contract");
    let second = block_on_future(run_consumption_stage_consumer_contract(
        &deps,
        params,
        build_consumption_stage_consumer_contract_payload(Default::default()),
    ))
    .expect("repeated seeded run must pass identically");

    // Assert
    assert_eq!(first, second);
    assert_eq!(first.accepted_cases_verified, 3);
    assert!(first.unaccepted_variants_refused > 0);
    assert!(first.bound_checks_verified >= 10);
    assert!(first.malformed_samples_refused >= 40);
    assert!(first.single_use_recoveries_verified >= 40);
} // consumer_contract_succeeds_deterministically_across_all_probes_and_bounds
