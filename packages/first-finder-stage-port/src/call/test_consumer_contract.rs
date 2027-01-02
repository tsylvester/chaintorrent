//! Unit tests for `run_first_finder_stage_consumer_contract` batch limits, accepted/bound checks, and passing reports in [`super`].

use crate::acceptance::FirstFinderStageCompositionRefusal;
use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderStageFinalityMode, FirstFinderStageIdentifier,
    FirstFinderStageInputForm, FirstFinderStageMemberDeclaration,
    FirstFinderStagePlanParametersOverrides, MAX_FIRST_FINDER_FRAME_BYTES,
    MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES, build_first_finder_stage_plan_parameters,
};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderReceiptFormMismatch,
    FirstFinderReceiptFormMismatchConstructorParams, FirstFinderRecoveryAction,
    FirstFinderStageCauseKind, FirstFinderStageDisposition, FirstFinderStageError,
    FirstFinderStageSlotForm, FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
    FirstFinderValueRefusalDetail,
};
use crate::port::{
    FirstFinderDurableBootstrapInputOverrides, FirstFinderStageFreshInput,
    FirstFinderStageInvocationEnvelope, FirstFinderStageLifecycleAction, FirstFinderStageOutput,
    FirstFinderStagePortPayloadOverrides, FirstFinderStagePortValidationError,
    ForegroundCasServedOutputOverrides, build_first_finder_durable_bootstrap_input,
    build_first_finder_stage_port_payload, build_foreground_cas_served_output,
};

use super::interface::{
    FirstFinderStageContractSection, FirstFinderStageContractViolation, MAX_CONTRACT_RUNNER_CASES,
};
use super::mock::{
    FirstFinderStageBoundCheckCaseOverrides, FirstFinderStageConsumerContractParamsOverrides,
    FirstFinderStageConsumerContractPayloadOverrides, FirstFinderStageContractDepsOverrides,
    FirstFinderStageMalformedInputCaseOverrides, FirstFinderStageProducerContractCaseOverrides,
    FirstFinderStageUnacceptedFormCaseOverrides, FirstFinderStageUnacceptedInvocationOverrides,
    build_first_finder_stage_bound_check_case, build_first_finder_stage_consumer_contract_params,
    build_first_finder_stage_consumer_contract_payload, build_first_finder_stage_contract_deps,
    build_first_finder_stage_malformed_input_case, build_first_finder_stage_producer_contract_case,
    build_first_finder_stage_unaccepted_form_case, build_first_finder_stage_unaccepted_invocation,
};
use super::run_first_finder_stage_consumer_contract;
use super::test::{
    ScriptedStagePort, SyntheticMemberError, assert_send, build_deps_with_bootstrap,
    poll_ready_once,
};

pub(super) fn build_durable_payload() -> super::interface::FirstFinderStageCallPayload {
    build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
        envelope: Some(FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(Box::new(
                build_first_finder_durable_bootstrap_input(
                    FirstFinderDurableBootstrapInputOverrides::default(),
                ),
            )),
        )),
        ..FirstFinderStagePortPayloadOverrides::default()
    })
}

pub(super) fn build_receipt_form_mismatch() -> FirstFinderReceiptFormMismatch {
    let accepted = build_first_finder_stage_producer_contract_case(
        FirstFinderStageProducerContractCaseOverrides::default(),
    )
    .input_forms;
    let output_form =
        build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default())
            .output_form();
    FirstFinderReceiptFormMismatch::try_new(FirstFinderReceiptFormMismatchConstructorParams {
        expected_form: FirstFinderStageSlotForm::Input(
            FirstFinderStageInputForm::ForegroundIngest(accepted.foreground_ingest),
        ),
        actual_form: FirstFinderStageSlotForm::Output(output_form),
    })
    .expect("distinct input and output slot forms must build mismatch")
}

/// Covers: FF-01@v3, FF-03@v3, BRANCH-CONSUMER-CONTRACT-INVALID-BATCH
/// Contract: run_first_finder_stage_consumer_contract refuses empty batches, oversized batches (> 256), and invalid port params across all four consumer sections.
/// Arrange: payloads with each of the four sections empty, one oversized section (257), and invalid finality-action port params on ConsumerAccepted, ConsumerUnaccepted, and ConsumerMalformed.
/// Act: run run_first_finder_stage_consumer_contract on each invalid payload.
/// Assert: each returns the exact EmptyCaseBatch, CaseBatchExceedsMaximum, or InvalidPortParams violation tagged with its owning FirstFinderStageContractSection.
#[test]
fn consumer_contract_refuses_empty_oversized_and_invalid_param_batches() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let call_deps = build_deps_with_bootstrap(ScriptedStagePort::returning_foreground_served());
    let contract_deps =
        build_first_finder_stage_contract_deps(&call_deps, FirstFinderStageContractDepsOverrides);
    let params = build_first_finder_stage_consumer_contract_params(
        &declaration,
        FirstFinderStageConsumerContractParamsOverrides::default(),
    );

    let empty_cases = [
        (
            build_first_finder_stage_consumer_contract_payload(
                FirstFinderStageConsumerContractPayloadOverrides {
                    accepted_cases: Some(Vec::new()),
                    ..FirstFinderStageConsumerContractPayloadOverrides::default()
                },
            ),
            FirstFinderStageContractSection::ConsumerAccepted,
        ),
        (
            build_first_finder_stage_consumer_contract_payload(
                FirstFinderStageConsumerContractPayloadOverrides {
                    unaccepted_form_cases: Some(Vec::new()),
                    ..FirstFinderStageConsumerContractPayloadOverrides::default()
                },
            ),
            FirstFinderStageContractSection::ConsumerUnaccepted,
        ),
        (
            build_first_finder_stage_consumer_contract_payload(
                FirstFinderStageConsumerContractPayloadOverrides {
                    boundary_bound_cases: Some(Vec::new()),
                    ..FirstFinderStageConsumerContractPayloadOverrides::default()
                },
            ),
            FirstFinderStageContractSection::ConsumerBoundPairs,
        ),
        (
            build_first_finder_stage_consumer_contract_payload(
                FirstFinderStageConsumerContractPayloadOverrides {
                    malformed_value_cases: Some(Vec::new()),
                    ..FirstFinderStageConsumerContractPayloadOverrides::default()
                },
            ),
            FirstFinderStageContractSection::ConsumerMalformed,
        ),
    ];

    let oversized_bound_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            boundary_bound_cases: Some(
                (0..=MAX_CONTRACT_RUNNER_CASES)
                    .map(|_| {
                        build_first_finder_stage_bound_check_case(
                            FirstFinderStageBoundCheckCaseOverrides::default(),
                        )
                    })
                    .collect(),
            ),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );
    let invalid_accepted_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            accepted_cases: Some(vec![build_first_finder_stage_producer_contract_case(
                FirstFinderStageProducerContractCaseOverrides {
                    target_phase: Some(FirstFinderBootstrapPhase::EscrowRaceRegistration),
                    lifecycle_action: Some(FirstFinderStageLifecycleAction::FinalizeProvisional),
                    ..FirstFinderStageProducerContractCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );
    let invalid_unaccepted_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            unaccepted_form_cases: Some(vec![build_first_finder_stage_unaccepted_form_case(
                FirstFinderStageUnacceptedFormCaseOverrides {
                    runtime_invocation: Some(Some(build_first_finder_stage_unaccepted_invocation(
                        FirstFinderStageUnacceptedInvocationOverrides {
                            target_phase: Some(FirstFinderBootstrapPhase::EscrowRaceRegistration),
                            lifecycle_action: Some(
                                FirstFinderStageLifecycleAction::FinalizeProvisional,
                            ),
                            ..FirstFinderStageUnacceptedInvocationOverrides::default()
                        },
                    ))),
                    ..FirstFinderStageUnacceptedFormCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );
    let invalid_malformed_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            malformed_value_cases: Some(vec![build_first_finder_stage_malformed_input_case(
                FirstFinderStageMalformedInputCaseOverrides {
                    target_phase: Some(FirstFinderBootstrapPhase::EscrowRaceRegistration),
                    lifecycle_action: Some(FirstFinderStageLifecycleAction::CompensateProvisional),
                    ..FirstFinderStageMalformedInputCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );

    // Act & Assert
    for (payload, expected_section) in empty_cases {
        let err = poll_ready_once(run_first_finder_stage_consumer_contract(
            &contract_deps,
            params.clone(),
            payload,
        ))
        .expect_err("empty section must fail");
        assert_eq!(
            err,
            FirstFinderStageContractViolation::EmptyCaseBatch {
                section: expected_section,
            }
        );
    }

    let oversized_err = poll_ready_once(run_first_finder_stage_consumer_contract(
        &contract_deps,
        params.clone(),
        oversized_bound_payload,
    ))
    .expect_err("oversized bound section must fail");
    assert_eq!(
        oversized_err,
        FirstFinderStageContractViolation::CaseBatchExceedsMaximum {
            section: FirstFinderStageContractSection::ConsumerBoundPairs,
            actual_count: 257,
            max_count: MAX_CONTRACT_RUNNER_CASES,
        }
    );

    let invalid_param_cases = [
        (
            invalid_accepted_payload,
            FirstFinderStageContractSection::ConsumerAccepted,
            FirstFinderStageLifecycleAction::FinalizeProvisional,
        ),
        (
            invalid_unaccepted_payload,
            FirstFinderStageContractSection::ConsumerUnaccepted,
            FirstFinderStageLifecycleAction::FinalizeProvisional,
        ),
        (
            invalid_malformed_payload,
            FirstFinderStageContractSection::ConsumerMalformed,
            FirstFinderStageLifecycleAction::CompensateProvisional,
        ),
    ];
    for (payload, expected_section, expected_action) in invalid_param_cases {
        let invalid_err = poll_ready_once(run_first_finder_stage_consumer_contract(
            &contract_deps,
            params.clone(),
            payload,
        ))
        .expect_err("invalid finality-action port params must fail");
        assert_eq!(
            invalid_err,
            FirstFinderStageContractViolation::InvalidPortParams {
                section: expected_section,
                case_index: 0,
                error: Box::new(
                    FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
                        phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
                        finality_mode: FirstFinderStageFinalityMode::Terminal,
                        lifecycle_action: expected_action,
                    },
                ),
            }
        );
    }
} // consumer_contract_refuses_empty_oversized_and_invalid_param_batches

/// Covers: FF-01@v3, FF-02@v3, FF-04@v3, BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-BOUND-FAILURE
/// Contract: run_first_finder_stage_consumer_contract fails on accepted-case defects (tagged ConsumerAccepted), at-bound refusal (AtBoundFormRefused), and out-of-bound admission (OutOfBoundFormAdmitted).
/// Arrange: payloads breaking accepted invocation, swapping out-of-bound into at_bound_plan_parameters, and setting out_of_bound_plan_parameters to an admitted bound.
/// Act: invoke run_first_finder_stage_consumer_contract on each defective payload.
/// Assert: each returns AcceptedInvocationFailed { ConsumerAccepted, .. }, AtBoundFormRefused { case_index: 0, .. }, and OutOfBoundFormAdmitted { case_index: 0 }.
#[test]
fn consumer_contract_detects_accepted_and_boundary_bound_failures() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let params = build_first_finder_stage_consumer_contract_params(
        &declaration,
        FirstFinderStageConsumerContractParamsOverrides::default(),
    );

    let fail_deps = build_deps_with_bootstrap(ScriptedStagePort::from_handler(|p, _| {
        Err(FirstFinderStageError::from_validated(
            FirstFinderValidatedErrorParams {
                phase: p.target_phase(),
                failed_capability: FirstFinderFailedCapability::ForegroundCasCommit,
                recovery_action: FirstFinderRecoveryAction::RetryWithFreshInputs,
                payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                    disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                    source: Box::new(SyntheticMemberError { code: 11 }),
                    unconsumed_inputs: None,
                },
            },
        ))
    }));
    let fail_contract_deps =
        build_first_finder_stage_contract_deps(&fail_deps, FirstFinderStageContractDepsOverrides);

    let ok_deps = build_deps_with_bootstrap(ScriptedStagePort::returning_foreground_served());
    let ok_contract_deps =
        build_first_finder_stage_contract_deps(&ok_deps, FirstFinderStageContractDepsOverrides);

    let at_bound_refused_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            boundary_bound_cases: Some(vec![build_first_finder_stage_bound_check_case(
                FirstFinderStageBoundCheckCaseOverrides {
                    at_bound_plan_parameters: Some(build_first_finder_stage_plan_parameters(
                        FirstFinderStagePlanParametersOverrides {
                            max_verified_slice_bytes: Some(
                                MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES.saturating_sub(1_usize),
                            ),
                            ..FirstFinderStagePlanParametersOverrides::default()
                        },
                    )),
                    ..FirstFinderStageBoundCheckCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );

    let out_of_bound_admitted_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            boundary_bound_cases: Some(vec![build_first_finder_stage_bound_check_case(
                FirstFinderStageBoundCheckCaseOverrides {
                    out_of_bound_plan_parameters: Some(build_first_finder_stage_plan_parameters(
                        FirstFinderStagePlanParametersOverrides::default(),
                    )),
                    ..FirstFinderStageBoundCheckCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );

    // Act
    let accepted_err = poll_ready_once(run_first_finder_stage_consumer_contract(
        &fail_contract_deps,
        params.clone(),
        build_first_finder_stage_consumer_contract_payload(
            FirstFinderStageConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("accepted invocation failure must fail consumer contract");
    let at_bound_err = poll_ready_once(run_first_finder_stage_consumer_contract(
        &ok_contract_deps,
        params.clone(),
        at_bound_refused_payload,
    ))
    .expect_err("at-bound refusal must fail consumer contract");
    let out_of_bound_err = poll_ready_once(run_first_finder_stage_consumer_contract(
        &ok_contract_deps,
        params,
        out_of_bound_admitted_payload,
    ))
    .expect_err("out-of-bound admission must fail consumer contract");

    // Assert
    assert_eq!(
        accepted_err,
        FirstFinderStageContractViolation::AcceptedInvocationFailed {
            section: FirstFinderStageContractSection::ConsumerAccepted,
            case_index: 0,
            disposition: FirstFinderStageDisposition::PreEffectFailure,
            phase: FirstFinderBootstrapPhase::ForegroundCasServe,
            failed_capability: FirstFinderFailedCapability::ForegroundCasCommit,
            cause_kind: FirstFinderStageCauseKind::MemberSource,
        }
    );
    assert_eq!(
        at_bound_err,
        FirstFinderStageContractViolation::AtBoundFormRefused {
            case_index: 0,
            refusal: Box::new(
                FirstFinderStageCompositionRefusal::StreamingFrameLimitOutOfRange {
                    declared_max_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES
                        .saturating_sub(1_usize),
                    declared_max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
                    actual_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                    actual_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
                },
            ),
        }
    );
    assert_eq!(
        out_of_bound_err,
        FirstFinderStageContractViolation::OutOfBoundFormAdmitted { case_index: 0 }
    );
} // consumer_contract_detects_accepted_and_boundary_bound_failures

/// Covers: FF-01@v3, FF-02@v3, FF-03@v3, FF-04@v3, FF-05@v3, FF-06@v3, FF-07@v3, FF-08@v3, FF-09@v3, CR-05@v3, BRANCH-CONSUMER-CONTRACT-PASS
/// Contract: run_first_finder_stage_consumer_contract passes and returns exact verified counts across accepted cases, pre-run + runtime unaccepted cases with ReceiptFormRefusal and single-use recovery, declared-bound pairs, and malformed-value ValueRefusal cases with single-use recovery.
/// Arrange: a conformant port serving ForegroundCasServed on ForegroundIngest, ReceiptFormRefusal with full eight-slot recovery on RegistryDeploymentAllocation, and ValueRefusal with full eight-slot recovery on KemSetupAndEncryption.
/// Act: invoke run_first_finder_stage_consumer_contract, verify Send future, and poll to completion.
/// Assert: Ok report records Bootstrap, verified_accepted_count == 1, verified_unaccepted_count == 2, verified_runtime_unaccepted_count == 1, verified_bound_pair_count == 1, verified_malformed_count == 1, and verified_single_use_recovery_count == 2.
#[test]
fn consumer_contract_passes_and_aggregates_all_four_categories_and_recoveries() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let port =
        ScriptedStagePort::from_handler(|params, payload| match payload.into_parts().envelope {
            FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::ForegroundIngest(_),
            ) => Ok(FirstFinderStageOutput::ForegroundCasServed(Box::new(
                build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default()),
            ))),
            FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::DurableBootstrap(durable),
            ) => {
                let unconsumed_inputs = Some(durable.into_unconsumed_inputs());
                match params.target_phase() {
                    FirstFinderBootstrapPhase::RegistryDeploymentAllocation => Err(
                        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                            phase: params.target_phase(),
                            failed_capability: FirstFinderFailedCapability::StageAdmission,
                            recovery_action:
                                FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
                            payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                                detail: FirstFinderValueRefusalDetail::ReceiptFormRefusal(
                                    Box::new(build_receipt_form_mismatch()),
                                ),
                                unconsumed_inputs,
                            },
                        }),
                    ),
                    FirstFinderBootstrapPhase::ForegroundCasServe
                    | FirstFinderBootstrapPhase::KemSetupAndEncryption
                    | FirstFinderBootstrapPhase::EscrowRaceRegistration
                    | FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant
                    | FirstFinderBootstrapPhase::EscrowCustodyHandover => Err(
                        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
                            phase: params.target_phase(),
                            failed_capability:
                                FirstFinderFailedCapability::PayloadEncryptionAndSidecar,
                            recovery_action:
                                FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
                            payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                                disposition: FirstFinderPreEffectDisposition::ValueRefusal,
                                source: Box::new(SyntheticMemberError { code: 77 }),
                                unconsumed_inputs,
                            },
                        }),
                    ),
                }
            }
            FirstFinderStageInvocationEnvelope::ResumeByKey(_) => {
                panic!("unexpected resume envelope in consumer pass test")
            }
        });
    let call_deps = build_deps_with_bootstrap(port);
    let contract_deps =
        build_first_finder_stage_contract_deps(&call_deps, FirstFinderStageContractDepsOverrides);
    let params = build_first_finder_stage_consumer_contract_params(
        &declaration,
        FirstFinderStageConsumerContractParamsOverrides::default(),
    );
    let payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            unaccepted_form_cases: Some(vec![
                build_first_finder_stage_unaccepted_form_case(
                    FirstFinderStageUnacceptedFormCaseOverrides::default(),
                ),
                build_first_finder_stage_unaccepted_form_case(
                    FirstFinderStageUnacceptedFormCaseOverrides {
                        runtime_invocation: Some(Some(
                            build_first_finder_stage_unaccepted_invocation(
                                FirstFinderStageUnacceptedInvocationOverrides {
                                    target_phase: Some(
                                        FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
                                    ),
                                    payload: Some(build_durable_payload()),
                                    ..FirstFinderStageUnacceptedInvocationOverrides::default()
                                },
                            ),
                        )),
                        ..FirstFinderStageUnacceptedFormCaseOverrides::default()
                    },
                ),
            ]),
            malformed_value_cases: Some(vec![build_first_finder_stage_malformed_input_case(
                FirstFinderStageMalformedInputCaseOverrides {
                    target_phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
                    payload: Some(build_durable_payload()),
                    ..FirstFinderStageMalformedInputCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );

    // Act
    let fut = run_first_finder_stage_consumer_contract(&contract_deps, params, payload);
    assert_send(&fut);
    let report = poll_ready_once(fut).expect("conformant consumer contract must pass");

    // Assert
    assert_eq!(report.identifier, FirstFinderStageIdentifier::Bootstrap);
    assert_eq!(report.verified_accepted_count, 1);
    assert_eq!(report.verified_unaccepted_count, 2);
    assert_eq!(report.verified_runtime_unaccepted_count, 1);
    assert_eq!(report.verified_bound_pair_count, 1);
    assert_eq!(report.verified_malformed_count, 1);
    assert_eq!(report.verified_single_use_recovery_count, 2);
} // consumer_contract_passes_and_aggregates_all_four_categories_and_recoveries
