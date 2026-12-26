//! Unit tests for `run_first_finder_stage_consumer_contract` unaccepted-form, malformed-value, and single-use recovery violation detection in [`super`].

use crate::acceptance::FirstFinderStageCompositionRefusal;
use crate::declaration::{
    FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase, FirstFinderStageMemberDeclaration,
};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderRecoveryAction,
    FirstFinderStageCauseKind, FirstFinderStageDisposition, FirstFinderStageError,
    FirstFinderStageUnconsumedInputsOverrides, FirstFinderValidatedErrorParams,
    FirstFinderValidatedErrorPayload, FirstFinderValueRefusalDetail,
    build_first_finder_stage_unconsumed_inputs,
};
use crate::port::{
    FirstFinderDurableBootstrapInputOverrides, FirstFinderStageFreshInput,
    FirstFinderStageInvocationEnvelope, FirstFinderStageOutput, FirstFinderStageOutputKind,
    ForegroundCasServedOutputOverrides, build_first_finder_durable_bootstrap_input,
    build_foreground_cas_served_output,
};

use super::interface::{FirstFinderStageContractSection, FirstFinderStageContractViolation};
use super::mock::{
    FirstFinderStageConsumerContractParamsOverrides,
    FirstFinderStageConsumerContractPayloadOverrides, FirstFinderStageContractDepsOverrides,
    FirstFinderStageMalformedInputCaseOverrides, FirstFinderStageProducerContractCaseOverrides,
    FirstFinderStageUnacceptedFormCaseOverrides, FirstFinderStageUnacceptedInvocationOverrides,
    build_first_finder_stage_consumer_contract_params,
    build_first_finder_stage_consumer_contract_payload, build_first_finder_stage_contract_deps,
    build_first_finder_stage_malformed_input_case, build_first_finder_stage_producer_contract_case,
    build_first_finder_stage_unaccepted_form_case, build_first_finder_stage_unaccepted_invocation,
};
use super::run_first_finder_stage_consumer_contract;
use super::test::{
    ScriptedStagePort, SyntheticMemberError, build_deps_with_bootstrap, poll_ready_once,
};
use super::test_consumer_contract::{build_durable_payload, build_receipt_form_mismatch};

fn make_split_deps(
    on_durable: fn(FirstFinderBootstrapPhase) -> FirstFinderStageError,
) -> super::interface::FirstFinderStageCallDeps {
    build_deps_with_bootstrap(ScriptedStagePort::from_handler(
        move |p, payload| match payload.envelope() {
            FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::ForegroundIngest(_),
            ) => Ok(FirstFinderStageOutput::ForegroundCasServed(Box::new(
                build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default()),
            ))),
            FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::DurableBootstrap(_),
            )
            | FirstFinderStageInvocationEnvelope::ResumeByKey(_) => {
                Err(on_durable(p.target_phase()))
            }
        },
    ))
}

/// Covers: FF-04@v3, FF-05@v3, FF-06@v3, FF-07@v3, CR-05@v3, BRANCH-CONSUMER-CONTRACT-UNACCEPTED-FORM-VIOLATION
/// Contract: run_first_finder_stage_consumer_contract reports UnacceptedFormAdmitted, UnacceptedRuntimeSucceeded, UnacceptedRuntimeWrongDisposition, UnacceptedRuntimeNotReceiptFormRefusal, MissingSingleUseRecovery, and SingleUseRecoverySummaryMismatch on defective unaccepted-form checks.
/// Arrange: one admitted unaccepted case plus five scripted ports exercising runtime Ok, PreEffectFailure, non-ReceiptFormRefusal ValueRefusal, missing unconsumed inputs, and partial-summary unconsumed inputs on Fresh(DurableBootstrap).
/// Act: invoke run_first_finder_stage_consumer_contract for each violation scenario.
/// Assert: each returns the exact expected violation variant with section ConsumerUnaccepted and case_index 0.
#[test]
fn consumer_contract_detects_all_unaccepted_form_and_recovery_violations() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let params = build_first_finder_stage_consumer_contract_params(
        &declaration,
        FirstFinderStageConsumerContractParamsOverrides::default(),
    );
    let ok_deps = build_deps_with_bootstrap(ScriptedStagePort::returning_foreground_served());
    let ok_contract_deps =
        build_first_finder_stage_contract_deps(&ok_deps, FirstFinderStageContractDepsOverrides);

    let admitted_unaccepted_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            unaccepted_form_cases: Some(vec![build_first_finder_stage_unaccepted_form_case(
                FirstFinderStageUnacceptedFormCaseOverrides {
                    input_forms: Some(
                        build_first_finder_stage_producer_contract_case(
                            FirstFinderStageProducerContractCaseOverrides::default(),
                        )
                        .input_forms,
                    ),
                    ..FirstFinderStageUnacceptedFormCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );
    let admitted_err = poll_ready_once(run_first_finder_stage_consumer_contract(
        &ok_contract_deps,
        params.clone(),
        admitted_unaccepted_payload,
    ))
    .expect_err("erroneously admitted unaccepted form must fail");
    assert_eq!(
        admitted_err,
        FirstFinderStageContractViolation::UnacceptedFormAdmitted { case_index: 0 }
    );

    let runtime_payload = || {
        build_first_finder_stage_consumer_contract_payload(
            FirstFinderStageConsumerContractPayloadOverrides {
                unaccepted_form_cases: Some(vec![build_first_finder_stage_unaccepted_form_case(
                    FirstFinderStageUnacceptedFormCaseOverrides {
                        runtime_invocation: Some(Some(
                            build_first_finder_stage_unaccepted_invocation(
                                FirstFinderStageUnacceptedInvocationOverrides {
                                    target_phase: Some(
                                        FirstFinderBootstrapPhase::KemSetupAndEncryption,
                                    ),
                                    payload: Some(build_durable_payload()),
                                    ..FirstFinderStageUnacceptedInvocationOverrides::default()
                                },
                            ),
                        )),
                        ..FirstFinderStageUnacceptedFormCaseOverrides::default()
                    },
                )]),
                ..FirstFinderStageConsumerContractPayloadOverrides::default()
            },
        )
    };

    // Act & Assert
    let succ_err = poll_ready_once(run_first_finder_stage_consumer_contract(
        &ok_contract_deps,
        params.clone(),
        runtime_payload(),
    ))
    .expect_err("runtime Ok on unaccepted form must fail");
    assert_eq!(
        succ_err,
        FirstFinderStageContractViolation::UnacceptedRuntimeSucceeded {
            case_index: 0,
            output_kind: FirstFinderStageOutputKind::ForegroundCasServed,
        }
    );

    let wrong_disp_deps = make_split_deps(|phase| {
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase,
            failed_capability: FirstFinderFailedCapability::StageAdmission,
            recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                source: Box::new(SyntheticMemberError { code: 1 }),
                unconsumed_inputs: None,
            },
        })
    });
    let wrong_disp_cdeps = build_first_finder_stage_contract_deps(
        &wrong_disp_deps,
        FirstFinderStageContractDepsOverrides,
    );
    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &wrong_disp_cdeps,
            params.clone(),
            runtime_payload(),
        ))
        .expect_err("non-ValueRefusal disposition must fail"),
        FirstFinderStageContractViolation::UnacceptedRuntimeWrongDisposition {
            case_index: 0,
            actual_disposition: FirstFinderStageDisposition::PreEffectFailure,
        }
    );

    let non_receipt_deps = make_split_deps(|phase| {
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase,
            failed_capability: FirstFinderFailedCapability::StageAdmission,
            recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::ValueRefusal,
                source: Box::new(SyntheticMemberError { code: 2 }),
                unconsumed_inputs: None,
            },
        })
    });
    let non_receipt_cdeps = build_first_finder_stage_contract_deps(
        &non_receipt_deps,
        FirstFinderStageContractDepsOverrides,
    );
    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &non_receipt_cdeps,
            params.clone(),
            runtime_payload(),
        ))
        .expect_err("non-ReceiptFormRefusal ValueRefusal must fail"),
        FirstFinderStageContractViolation::UnacceptedRuntimeNotReceiptFormRefusal {
            case_index: 0,
            actual_cause_kind: FirstFinderStageCauseKind::MemberSource,
        }
    );

    let missing_rec_deps = make_split_deps(|phase| {
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase,
            failed_capability: FirstFinderFailedCapability::StageAdmission,
            recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                detail: FirstFinderValueRefusalDetail::ReceiptFormRefusal(Box::new(
                    build_receipt_form_mismatch(),
                )),
                unconsumed_inputs: None,
            },
        })
    });
    let missing_rec_cdeps = build_first_finder_stage_contract_deps(
        &missing_rec_deps,
        FirstFinderStageContractDepsOverrides,
    );
    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &missing_rec_cdeps,
            params.clone(),
            runtime_payload(),
        ))
        .expect_err("missing single-use recovery must fail"),
        FirstFinderStageContractViolation::MissingSingleUseRecovery {
            section: FirstFinderStageContractSection::ConsumerUnaccepted,
            case_index: 0,
        }
    );

    let mismatch_rec_deps = make_split_deps(|phase| {
        let partial = build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides::default(),
        );
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase,
            failed_capability: FirstFinderFailedCapability::StageAdmission,
            recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                detail: FirstFinderValueRefusalDetail::ReceiptFormRefusal(Box::new(
                    build_receipt_form_mismatch(),
                )),
                unconsumed_inputs: Some(partial),
            },
        })
    });
    let mismatch_rec_cdeps = build_first_finder_stage_contract_deps(
        &mismatch_rec_deps,
        FirstFinderStageContractDepsOverrides,
    );
    let expected_full_summary = build_first_finder_durable_bootstrap_input(
        FirstFinderDurableBootstrapInputOverrides::default(),
    )
    .into_unconsumed_inputs()
    .summary();
    let expected_partial_summary = build_first_finder_stage_unconsumed_inputs(
        FirstFinderStageUnconsumedInputsOverrides::default(),
    )
    .summary();
    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &mismatch_rec_cdeps,
            params,
            runtime_payload(),
        ))
        .expect_err("partial recovery summary must fail"),
        FirstFinderStageContractViolation::SingleUseRecoverySummaryMismatch {
            section: FirstFinderStageContractSection::ConsumerUnaccepted,
            case_index: 0,
            expected_summary: Box::new(expected_full_summary),
            actual_summary: Box::new(expected_partial_summary),
        }
    );
} // consumer_contract_detects_all_unaccepted_form_and_recovery_violations

/// Covers: FF-04@v3, FF-05@v3, FF-06@v3, FF-07@v3, CR-05@v3, BRANCH-CONSUMER-CONTRACT-MALFORMED-VALUE-VIOLATION
/// Contract: run_first_finder_stage_consumer_contract reports AcceptedCaseRefused, MalformedInputSucceeded, MalformedInputWrongDisposition, MissingSingleUseRecovery, and SingleUseRecoverySummaryMismatch on defective malformed-value checks.
/// Arrange: one malformed case refused by acceptance plus four ports returning Ok, PreEffectFailure, ValueRefusal without recovery, and ValueRefusal with partial recovery on a Fresh(DurableBootstrap) malformed case.
/// Act: invoke run_first_finder_stage_consumer_contract for each violation scenario.
/// Assert: each returns the exact expected violation variant tagged with ConsumerMalformed and case_index 0.
#[test]
fn consumer_contract_detects_all_malformed_value_and_recovery_violations() {
    // Arrange
    let declaration = FirstFinderStageMemberDeclaration::canonical_bootstrap_declaration();
    let params = build_first_finder_stage_consumer_contract_params(
        &declaration,
        FirstFinderStageConsumerContractParamsOverrides::default(),
    );
    let ok_deps = build_deps_with_bootstrap(ScriptedStagePort::returning_foreground_served());
    let ok_contract_deps =
        build_first_finder_stage_contract_deps(&ok_deps, FirstFinderStageContractDepsOverrides);

    let unaccepted_malformed_payload = build_first_finder_stage_consumer_contract_payload(
        FirstFinderStageConsumerContractPayloadOverrides {
            malformed_value_cases: Some(vec![build_first_finder_stage_malformed_input_case(
                FirstFinderStageMalformedInputCaseOverrides {
                    input_forms: Some(
                        build_first_finder_stage_unaccepted_form_case(
                            FirstFinderStageUnacceptedFormCaseOverrides::default(),
                        )
                        .input_forms,
                    ),
                    ..FirstFinderStageMalformedInputCaseOverrides::default()
                },
            )]),
            ..FirstFinderStageConsumerContractPayloadOverrides::default()
        },
    );

    let durable_malformed_payload = || {
        build_first_finder_stage_consumer_contract_payload(
            FirstFinderStageConsumerContractPayloadOverrides {
                malformed_value_cases: Some(vec![build_first_finder_stage_malformed_input_case(
                    FirstFinderStageMalformedInputCaseOverrides {
                        target_phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
                        payload: Some(build_durable_payload()),
                        ..FirstFinderStageMalformedInputCaseOverrides::default()
                    },
                )]),
                ..FirstFinderStageConsumerContractPayloadOverrides::default()
            },
        )
    };

    // Act & Assert
    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &ok_contract_deps,
            params.clone(),
            unaccepted_malformed_payload,
        ))
        .expect_err("malformed case with unaccepted forms must fail"),
        FirstFinderStageContractViolation::AcceptedCaseRefused {
            section: FirstFinderStageContractSection::ConsumerMalformed,
            case_index: 0,
            refusal: Box::new(
                FirstFinderStageCompositionRefusal::BootstrapOriginConflict {
                    plan_origin: FirstFinderBootstrapOrigin::DirectOnMiss,
                    slot_origin: FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure,
                }
            ),
        }
    );

    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &ok_contract_deps,
            params.clone(),
            durable_malformed_payload(),
        ))
        .expect_err("malformed input returning Ok must fail"),
        FirstFinderStageContractViolation::MalformedInputSucceeded {
            case_index: 0,
            output_kind: FirstFinderStageOutputKind::ForegroundCasServed,
        }
    );

    let wrong_disp_deps = make_split_deps(|phase| {
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase,
            failed_capability: FirstFinderFailedCapability::PayloadEncryptionAndSidecar,
            recovery_action: FirstFinderRecoveryAction::RetryWithFreshInputs,
            payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                source: Box::new(SyntheticMemberError { code: 3 }),
                unconsumed_inputs: None,
            },
        })
    });
    let wrong_disp_cdeps = build_first_finder_stage_contract_deps(
        &wrong_disp_deps,
        FirstFinderStageContractDepsOverrides,
    );
    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &wrong_disp_cdeps,
            params.clone(),
            durable_malformed_payload(),
        ))
        .expect_err("malformed input returning PreEffectFailure must fail"),
        FirstFinderStageContractViolation::MalformedInputWrongDisposition {
            case_index: 0,
            actual_disposition: FirstFinderStageDisposition::PreEffectFailure,
        }
    );

    let missing_rec_deps = make_split_deps(|phase| {
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase,
            failed_capability: FirstFinderFailedCapability::PayloadEncryptionAndSidecar,
            recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::ValueRefusal,
                source: Box::new(SyntheticMemberError { code: 4 }),
                unconsumed_inputs: None,
            },
        })
    });
    let missing_rec_cdeps = build_first_finder_stage_contract_deps(
        &missing_rec_deps,
        FirstFinderStageContractDepsOverrides,
    );
    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &missing_rec_cdeps,
            params.clone(),
            durable_malformed_payload(),
        ))
        .expect_err("malformed ValueRefusal missing single-use recovery must fail"),
        FirstFinderStageContractViolation::MissingSingleUseRecovery {
            section: FirstFinderStageContractSection::ConsumerMalformed,
            case_index: 0,
        }
    );

    let mismatch_rec_deps = make_split_deps(|phase| {
        let partial = build_first_finder_stage_unconsumed_inputs(
            FirstFinderStageUnconsumedInputsOverrides::default(),
        );
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase,
            failed_capability: FirstFinderFailedCapability::PayloadEncryptionAndSidecar,
            recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::ValueRefusal,
                source: Box::new(SyntheticMemberError { code: 5 }),
                unconsumed_inputs: Some(partial),
            },
        })
    });
    let mismatch_rec_cdeps = build_first_finder_stage_contract_deps(
        &mismatch_rec_deps,
        FirstFinderStageContractDepsOverrides,
    );
    let expected_full_summary = build_first_finder_durable_bootstrap_input(
        FirstFinderDurableBootstrapInputOverrides::default(),
    )
    .into_unconsumed_inputs()
    .summary();
    let expected_partial_summary = build_first_finder_stage_unconsumed_inputs(
        FirstFinderStageUnconsumedInputsOverrides::default(),
    )
    .summary();
    assert_eq!(
        poll_ready_once(run_first_finder_stage_consumer_contract(
            &mismatch_rec_cdeps,
            params,
            durable_malformed_payload(),
        ))
        .expect_err("malformed ValueRefusal with partial recovery summary must fail"),
        FirstFinderStageContractViolation::SingleUseRecoverySummaryMismatch {
            section: FirstFinderStageContractSection::ConsumerMalformed,
            case_index: 0,
            expected_summary: Box::new(expected_full_summary),
            actual_summary: Box::new(expected_partial_summary),
        }
    );
} // consumer_contract_detects_all_malformed_value_and_recovery_violations
