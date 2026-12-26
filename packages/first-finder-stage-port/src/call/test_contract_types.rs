//! Unit tests for contract-runner closed enums (`ALL`, `Ord`, `name`), `FirstFinderStageContractViolation` `Display`/`Error::source`, and exact-signature function mocks in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use crate::acceptance::FirstFinderStageCompositionRefusal;
use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderDeclaredSlotKind, FirstFinderStageFinalityMode,
    FirstFinderStageIdentifier, FirstFinderStageMemberDeclaration, FirstFinderStageOutputForm,
};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderStageCauseKind, FirstFinderStageDisposition,
    FirstFinderStageUnconsumedInputsSummaryOverrides,
    build_first_finder_stage_unconsumed_inputs_summary,
};
use crate::port::{
    FirstFinderStageLifecycleAction, FirstFinderStageOutputKind,
    FirstFinderStagePortPayloadOverrides, FirstFinderStagePortValidationError,
    ForegroundCasServedOutputOverrides, build_first_finder_stage_port_payload,
    build_foreground_cas_served_output,
};

use super::interface::{
    CallFirstFinderStageFn, FirstFinderStageConsumerContractFn, FirstFinderStageContractSection,
    FirstFinderStageContractViolation, FirstFinderStageEmittedProductSlot,
    FirstFinderStageProducerContractFn, MAX_CONTRACT_RUNNER_CASES,
};
use super::mock::{
    FirstFinderStageCallDepsOverrides, FirstFinderStageCallParamsOverrides,
    FirstFinderStageConsumerContractParamsOverrides,
    FirstFinderStageConsumerContractPayloadOverrides, FirstFinderStageContractDepsOverrides,
    FirstFinderStageProducerContractParamsOverrides,
    FirstFinderStageProducerContractPayloadOverrides, build_first_finder_stage_call_deps,
    build_first_finder_stage_call_params, build_first_finder_stage_consumer_contract_params,
    build_first_finder_stage_consumer_contract_payload, build_first_finder_stage_contract_deps,
    build_first_finder_stage_producer_contract_params,
    build_first_finder_stage_producer_contract_payload, mock_call_first_finder_stage,
    mock_run_first_finder_stage_consumer_contract, mock_run_first_finder_stage_producer_contract,
};
use super::test::{assert_send_sync, poll_ready_once};

/// Covers: FF-01@v3, FF-04@v3, CR-05@v3, BRANCH-CONTRACT-ENUM-ORDER-AND-SPELLING
/// Contract: FirstFinderStageContractSection::ALL and FirstFinderStageEmittedProductSlot::ALL are strictly ascending in derived Ord, match BTreeSet iteration order, and map every variant to a distinct lowercase snake-case spelling.
/// Arrange: FirstFinderStageContractSection::ALL and FirstFinderStageEmittedProductSlot::ALL.
/// Act: collect into BTreeSet, check pairwise strict ascending Ord, and map each variant via name().
/// Assert: BTreeSet iteration equals ALL verbatim and all names match their exact expected snake-case spellings without duplicates.
#[test]
fn contract_closed_enums_preserve_ascending_ord_and_distinct_spellings() {
    // Arrange
    let sections = FirstFinderStageContractSection::ALL;
    let slots = FirstFinderStageEmittedProductSlot::ALL;

    // Act
    let section_set: Vec<FirstFinderStageContractSection> = sections
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let slot_set: Vec<FirstFinderStageEmittedProductSlot> = slots
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let section_names = sections.map(FirstFinderStageContractSection::name);
    let slot_names = slots.map(FirstFinderStageEmittedProductSlot::name);

    // Assert
    assert!(sections.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(slots.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(section_set.as_slice(), sections.as_slice());
    assert_eq!(slot_set.as_slice(), slots.as_slice());
    assert_eq!(
        section_names,
        [
            "producer_accepted",
            "consumer_accepted",
            "consumer_unaccepted",
            "consumer_bound_pairs",
            "consumer_malformed",
        ]
    );
    assert_eq!(
        slot_names,
        [
            "foreground_plaintext_root",
            "bootstrap_deployment_id",
            "bootstrap_hash_card",
            "bootstrap_ciphertext_root",
            "bootstrap_sidecar_root",
            "bootstrap_ciphertext_locator",
            "bootstrap_sidecar_locator",
            "bootstrap_self_grant_envelope",
            "bootstrap_self_grant_interval",
            "checkpoint_fencing_token",
        ]
    );
} // contract_closed_enums_preserve_ascending_ord_and_distinct_spellings

/// Covers: FF-01@v3, FF-04@v3, CR-05@v3, BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE
/// Contract: FirstFinderStageContractViolation formats deterministic secret-free Display text across all 18 variants and delegates Error::source to Some(inner) strictly on InvalidPortParams, AcceptedCaseRefused, and AtBoundFormRefused and None on all remaining variants.
/// Arrange: one instance of every FirstFinderStageContractViolation variant paired with its expected Display substring and whether source() must be Some.
/// Act: render Display and inspect std::error::Error::source across all 18 variants.
/// Assert: every Display string is non-empty and contains its expected identifier spelling/token, source() is Some with exact downcast on the three wrapping variants, and source() is None on the remaining 15 variants.
#[test]
fn contract_violation_display_and_error_source_cover_all_variants() {
    // Arrange
    assert_send_sync::<FirstFinderStageContractViolation>();
    let port_error =
        FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
            phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
            finality_mode: FirstFinderStageFinalityMode::Terminal,
            lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
        };
    let refusal = FirstFinderStageCompositionRefusal::UpstreamNonCompensableStage;
    let output_form: FirstFinderStageOutputForm =
        build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default())
            .output_form();
    let summary = build_first_finder_stage_unconsumed_inputs_summary(
        FirstFinderStageUnconsumedInputsSummaryOverrides::default(),
    );
    let cases: Vec<(FirstFinderStageContractViolation, &str, bool)> = vec![
        (
            FirstFinderStageContractViolation::EmptyCaseBatch {
                section: FirstFinderStageContractSection::ProducerAccepted,
            },
            "producer_accepted",
            false,
        ),
        (
            FirstFinderStageContractViolation::CaseBatchExceedsMaximum {
                section: FirstFinderStageContractSection::ConsumerMalformed,
                actual_count: 257,
                max_count: MAX_CONTRACT_RUNNER_CASES,
            },
            "consumer_malformed",
            false,
        ),
        (
            FirstFinderStageContractViolation::InvalidPortParams {
                section: FirstFinderStageContractSection::ConsumerAccepted,
                case_index: 2,
                error: Box::new(port_error.clone()),
            },
            "consumer_accepted",
            true,
        ),
        (
            FirstFinderStageContractViolation::AcceptedCaseRefused {
                section: FirstFinderStageContractSection::ProducerAccepted,
                case_index: 0,
                refusal: Box::new(refusal.clone()),
            },
            "producer_accepted",
            true,
        ),
        (
            FirstFinderStageContractViolation::PayloadFormBundleMismatch {
                section: FirstFinderStageContractSection::ProducerAccepted,
                case_index: 1,
                slot_kind: FirstFinderDeclaredSlotKind::DeploymentBootstrap,
            },
            "deployment_bootstrap",
            false,
        ),
        (
            FirstFinderStageContractViolation::AcceptedInvocationFailed {
                section: FirstFinderStageContractSection::ConsumerAccepted,
                case_index: 3,
                disposition: FirstFinderStageDisposition::PreEffectFailure,
                phase: FirstFinderBootstrapPhase::KemSetupAndEncryption,
                failed_capability: FirstFinderFailedCapability::PayloadEncryptionAndSidecar,
                cause_kind: FirstFinderStageCauseKind::MemberSource,
            },
            "pre_effect_failure",
            false,
        ),
        (
            FirstFinderStageContractViolation::EmittedOutputFormDisagreement {
                section: FirstFinderStageContractSection::ProducerAccepted,
                case_index: 0,
                expected_form: Box::new(output_form),
                actual_form: Box::new(output_form),
            },
            "producer_accepted",
            false,
        ),
        (
            FirstFinderStageContractViolation::EmittedProductConformanceFailed {
                section: FirstFinderStageContractSection::ProducerAccepted,
                case_index: 0,
                product_slot: FirstFinderStageEmittedProductSlot::BootstrapHashCard,
            },
            "bootstrap_hash_card",
            false,
        ),
        (
            FirstFinderStageContractViolation::UnacceptedFormAdmitted { case_index: 4 },
            "4",
            false,
        ),
        (
            FirstFinderStageContractViolation::UnacceptedRuntimeSucceeded {
                case_index: 1,
                output_kind: FirstFinderStageOutputKind::ForegroundCasServed,
            },
            "foreground_cas_served",
            false,
        ),
        (
            FirstFinderStageContractViolation::UnacceptedRuntimeWrongDisposition {
                case_index: 1,
                actual_disposition: FirstFinderStageDisposition::PreEffectFailure,
            },
            "pre_effect_failure",
            false,
        ),
        (
            FirstFinderStageContractViolation::UnacceptedRuntimeNotReceiptFormRefusal {
                case_index: 1,
                actual_cause_kind: FirstFinderStageCauseKind::MemberSource,
            },
            "member_source",
            false,
        ),
        (
            FirstFinderStageContractViolation::AtBoundFormRefused {
                case_index: 0,
                refusal: Box::new(refusal.clone()),
            },
            "0",
            true,
        ),
        (
            FirstFinderStageContractViolation::OutOfBoundFormAdmitted { case_index: 5 },
            "5",
            false,
        ),
        (
            FirstFinderStageContractViolation::MalformedInputSucceeded {
                case_index: 2,
                output_kind: FirstFinderStageOutputKind::BootstrapCompleted,
            },
            "bootstrap_completed",
            false,
        ),
        (
            FirstFinderStageContractViolation::MalformedInputWrongDisposition {
                case_index: 2,
                actual_disposition: FirstFinderStageDisposition::AmbiguousInFlightFailure,
            },
            "ambiguous_in_flight_failure",
            false,
        ),
        (
            FirstFinderStageContractViolation::MissingSingleUseRecovery {
                section: FirstFinderStageContractSection::ConsumerUnaccepted,
                case_index: 1,
            },
            "consumer_unaccepted",
            false,
        ),
        (
            FirstFinderStageContractViolation::SingleUseRecoverySummaryMismatch {
                section: FirstFinderStageContractSection::ConsumerMalformed,
                case_index: 2,
                expected_summary: Box::new(summary.clone()),
                actual_summary: Box::new(summary),
            },
            "consumer_malformed",
            false,
        ),
    ];

    // Act & Assert
    for (violation, expected_token, expect_source) in cases {
        let rendered = violation.to_string();
        assert!(
            rendered.contains(expected_token),
            "expected Display '{rendered}' to contain '{expected_token}'"
        );
        match violation.source() {
            Some(inner) => {
                assert!(expect_source, "unexpected Error::source on {violation:?}");
                let is_port = inner
                    .downcast_ref::<FirstFinderStagePortValidationError>()
                    .is_some_and(|err| err == &port_error);
                let is_refusal = inner
                    .downcast_ref::<FirstFinderStageCompositionRefusal>()
                    .is_some_and(|err| err == &refusal);
                assert!(is_port || is_refusal);
            }
            None => {
                assert!(!expect_source, "missing Error::source on {violation:?}");
            }
        }
    }
} // contract_violation_display_and_error_source_cover_all_variants

/// Covers: FF-01@v3, FF-02@v3, BRANCH-CALL-DISPATCH-FRESH-OR-RESUME-SUCCESS@v3
/// Contract: standalone function mocks match CallFirstFinderStageFn, FirstFinderStageProducerContractFn, and FirstFinderStageConsumerContractFn with zero extra parameters and return valid default results.
/// Arrange: function pointers bound to mock_call_first_finder_stage, mock_run_first_finder_stage_producer_contract, and mock_run_first_finder_stage_consumer_contract.
/// Act: invoke all three function pointers with built defaults and poll each future to completion.
/// Assert: mock call resolves to Ok(ForegroundCasServed), mock producer contract resolves to Ok with verified_case_count == 1, and mock consumer contract resolves to Ok with verified_accepted_count == 1.
#[test]
fn standalone_function_mocks_satisfy_production_function_signatures() {
    // Arrange
    let call_fn: CallFirstFinderStageFn = mock_call_first_finder_stage;
    let producer_fn: FirstFinderStageProducerContractFn =
        mock_run_first_finder_stage_producer_contract;
    let consumer_fn: FirstFinderStageConsumerContractFn =
        mock_run_first_finder_stage_consumer_contract;
    let call_deps =
        build_first_finder_stage_call_deps(FirstFinderStageCallDepsOverrides::default());
    let contract_deps =
        build_first_finder_stage_contract_deps(&call_deps, FirstFinderStageContractDepsOverrides);
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();

    // Act
    let call_out = poll_ready_once(call_fn(
        &call_deps,
        build_first_finder_stage_call_params(FirstFinderStageCallParamsOverrides::default()),
        build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides::default()),
    ))
    .expect("mock call must return Ok");
    let producer_report = poll_ready_once(producer_fn(
        &contract_deps,
        build_first_finder_stage_producer_contract_params(
            &declaration,
            FirstFinderStageProducerContractParamsOverrides::default(),
        ),
        build_first_finder_stage_producer_contract_payload(
            FirstFinderStageProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect("mock producer contract must return Ok");
    let consumer_report = poll_ready_once(consumer_fn(
        &contract_deps,
        build_first_finder_stage_consumer_contract_params(
            &declaration,
            FirstFinderStageConsumerContractParamsOverrides::default(),
        ),
        build_first_finder_stage_consumer_contract_payload(
            FirstFinderStageConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect("mock consumer contract must return Ok");

    // Assert
    assert_eq!(
        call_out.kind(),
        FirstFinderStageOutputKind::ForegroundCasServed
    );
    assert_eq!(
        producer_report.identifier,
        FirstFinderStageIdentifier::Bootstrap
    );
    assert_eq!(producer_report.verified_case_count, 1);
    assert_eq!(
        consumer_report.identifier,
        FirstFinderStageIdentifier::Bootstrap
    );
    assert_eq!(consumer_report.verified_accepted_count, 1);
} // standalone_function_mocks_satisfy_production_function_signatures
