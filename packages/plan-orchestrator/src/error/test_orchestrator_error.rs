//! Unit tests for `OrchestratorError` constructor invariants, recovery actions, reference downcasting, consuming single-use extraction, equality, and secret-free formatting.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use super::interface::{
    ErrorPrimitiveValidationError, MAX_COMPENSATION_FAILURE_COUNT,
    MAX_RECOVERED_SINGLE_USE_INPUT_COUNT, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, RecoveredInputOrigin,
};
use super::interface_runtime::OrchestratorError;
use super::mock::{
    SampleOpaqueFamilyError, SampleOpaqueFamilyErrorOverrides, SlotNameConstructorParamsOverrides,
    StageFailureContextOverrides, StageIdConstructorParamsOverrides,
    build_sample_opaque_family_error, build_slot_name, build_stage_failure_context, build_stage_id,
};
use super::mock_runtime::{
    CompensationStageFailureParamsOverrides, OrchestratorErrorConstructorParamsOverrides,
    RecoveredSingleUseInputParamsOverrides, build_compensation_stage_failure,
    build_orchestrator_error, build_orchestrator_error_constructor_params,
    build_recovered_single_use_input,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateRuntimeError {
    code: u16,
}

impl Display for AlternateRuntimeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate runtime error ({})", self.code)
    }
}

impl Error for AlternateRuntimeError {}

fn assert_thread_safe_error<E: Error + Send + Sync + 'static>() {}

/// Covers: SI-10@v2, XA-04@v3, BRANCH-ORCH-ERROR-INVALID-RUN-SCOPE, BRANCH-ORCH-ERROR-COMPENSATION-EXCEEDS-MAX, BRANCH-ORCH-ERROR-RECOVERED-EXCEEDS-MAX, BRANCH-ORCH-ERROR-REPLAYED-FORBIDS-RECOVERED, BRANCH-ORCH-ERROR-REPLAYED-MISSING-OUTCOME, BRANCH-ORCH-ERROR-NON-REPLAYED-UNEXPECTED-OUTCOME, BRANCH-ORCH-ERROR-TRIGGER-RECOVERY-FORBIDDEN
/// Contract: OrchestratorError::try_new refuses non-SagaRun run keys, oversized compensation or recovered-input vectors, any recovered inputs or missing outcome on ReplayedFailure, observed outcomes on non-replayed dispositions, and triggering-stage recovery on post-effect or ambiguous dispositions.
/// Arrange: invalid OrchestratorErrorConstructorParams covering all seven refusal invariants.
/// Act: invoke OrchestratorError::try_new for each invalid parameter configuration.
/// Assert: each invocation fails with the exact expected ErrorPrimitiveValidationError variant.
#[test]
fn orchestrator_error_try_new_enforces_all_construction_invariants() {
    // Arrange
    assert_thread_safe_error::<OrchestratorError>();
    let non_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let too_many_compensations: Vec<_> = (0..MAX_COMPENSATION_FAILURE_COUNT.saturating_add(1))
        .map(|_| build_compensation_stage_failure(Default::default()))
        .collect();
    let too_many_recovered: Vec<_> = (0..MAX_RECOVERED_SINGLE_USE_INPUT_COUNT.saturating_add(1))
        .map(|_| build_recovered_single_use_input(Default::default()))
        .collect();
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );

    let cases = [
        (
            "BRANCH-ORCH-ERROR-INVALID-RUN-SCOPE: invalid_run_scope",
            build_orchestrator_error_constructor_params(
                OrchestratorErrorConstructorParamsOverrides {
                    run_idempotency_key: Some(Some(non_run_key)),
                    ..Default::default()
                },
            ),
            ErrorPrimitiveValidationError::InvalidRunIdempotencyScopeKind {
                actual_scope_kind: IdempotencyScopeKind::StageExecution,
            },
        ),
        (
            "BRANCH-ORCH-ERROR-COMPENSATION-EXCEEDS-MAX: compensation_exceeds_max",
            build_orchestrator_error_constructor_params(
                OrchestratorErrorConstructorParamsOverrides {
                    compensation_failures: Some(too_many_compensations),
                    ..Default::default()
                },
            ),
            ErrorPrimitiveValidationError::CompensationFailuresExceedMaximum {
                actual_count: MAX_COMPENSATION_FAILURE_COUNT.saturating_add(1),
                max_count: MAX_COMPENSATION_FAILURE_COUNT,
            },
        ),
        (
            "BRANCH-ORCH-ERROR-RECOVERED-EXCEEDS-MAX: recovered_exceeds_max",
            build_orchestrator_error_constructor_params(
                OrchestratorErrorConstructorParamsOverrides {
                    recovered_single_use_inputs: Some(too_many_recovered),
                    ..Default::default()
                },
            ),
            ErrorPrimitiveValidationError::RecoveredInputsExceedMaximum {
                actual_count: MAX_RECOVERED_SINGLE_USE_INPUT_COUNT.saturating_add(1),
                max_count: MAX_RECOVERED_SINGLE_USE_INPUT_COUNT,
            },
        ),
        (
            "BRANCH-ORCH-ERROR-REPLAYED-FORBIDS-RECOVERED: replayed_forbids_recovered",
            build_orchestrator_error_constructor_params(
                OrchestratorErrorConstructorParamsOverrides {
                    disposition: Some(OrchestratorFailureDisposition::ReplayedFailure),
                    recovered_single_use_inputs: Some(vec![build_recovered_single_use_input(
                        RecoveredSingleUseInputParamsOverrides {
                            origin: Some(RecoveredInputOrigin::UnexecutedDownstreamStage),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
            ErrorPrimitiveValidationError::ReplayedFailureForbidsRecoveredInputs,
        ),
        (
            "BRANCH-ORCH-ERROR-REPLAYED-MISSING-OUTCOME: replayed_missing_outcome",
            build_orchestrator_error_constructor_params(
                OrchestratorErrorConstructorParamsOverrides {
                    disposition: Some(OrchestratorFailureDisposition::ReplayedFailure),
                    observed_settlement: Some(None),
                    ..Default::default()
                },
            ),
            ErrorPrimitiveValidationError::ObservedOutcomeRequiredForReplayedFailure,
        ),
        (
            "BRANCH-ORCH-ERROR-NON-REPLAYED-UNEXPECTED-OUTCOME: non_replayed_unexpected_outcome",
            build_orchestrator_error_constructor_params(
                OrchestratorErrorConstructorParamsOverrides {
                    disposition: Some(OrchestratorFailureDisposition::AmbiguousInFlightFailure),
                    observed_settlement: Some(Some(outcome)),
                    ..Default::default()
                },
            ),
            ErrorPrimitiveValidationError::ObservedOutcomeForbiddenForDisposition {
                disposition: OrchestratorFailureDisposition::AmbiguousInFlightFailure,
            },
        ),
        (
            "BRANCH-ORCH-ERROR-TRIGGER-RECOVERY-FORBIDDEN: settled_forbids_trigger_recovery",
            build_orchestrator_error_constructor_params(
                OrchestratorErrorConstructorParamsOverrides {
                    disposition: Some(OrchestratorFailureDisposition::SettledPostEffectFailure),
                    recovered_single_use_inputs: Some(vec![build_recovered_single_use_input(
                        RecoveredSingleUseInputParamsOverrides {
                            origin: Some(RecoveredInputOrigin::TriggeringStage),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
            ErrorPrimitiveValidationError::TriggeringStageRecoveryForbidden {
                disposition: OrchestratorFailureDisposition::SettledPostEffectFailure,
            },
        ),
        (
            "BRANCH-ORCH-ERROR-TRIGGER-RECOVERY-FORBIDDEN: ambiguous_forbids_trigger_recovery",
            build_orchestrator_error_constructor_params(
                OrchestratorErrorConstructorParamsOverrides {
                    disposition: Some(OrchestratorFailureDisposition::AmbiguousInFlightFailure),
                    recovered_single_use_inputs: Some(vec![build_recovered_single_use_input(
                        RecoveredSingleUseInputParamsOverrides {
                            origin: Some(RecoveredInputOrigin::TriggeringStage),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
            ErrorPrimitiveValidationError::TriggeringStageRecoveryForbidden {
                disposition: OrchestratorFailureDisposition::AmbiguousInFlightFailure,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected) in cases {
        let refused = OrchestratorError::try_new(params);
        assert_eq!(refused, Err(expected), "case={case_name}");
    }
} // orchestrator_error_try_new_enforces_all_construction_invariants

/// Covers: SI-10@v2, XA-04@v3, BRANCH-ORCH-ERROR-VALID@v2, BRANCH-ORCH-ERROR-ACCESSORS@v2, BRANCH-ORCH-ERROR-RECOVERY-COMPENSATION-FAILED, BRANCH-ORCH-ERROR-RECOVERY-RECOVERABLE-REFUSAL, BRANCH-ORCH-ERROR-RECOVERY-REPLAYED, BRANCH-ORCH-ERROR-RECOVERY-AMBIGUOUS, BRANCH-ORCH-ERROR-RECOVERY-SETTLED-POST-EFFECT
/// Contract: OrchestratorError admits valid parameters into pointer-sized boxed state, exposes every attribution accessor, prioritizes EscalateToOperatorForReconciliation whenever compensation failures are present, and maps each clean disposition to its exact safe non-bypass recovery action.
/// Arrange: valid OrchestratorError instances spanning all five dispositions without compensation failures plus a PreEffectFailure with one compensation failure.
/// Act: measure size_of::<OrchestratorError>() and read all accessors and recovery_action() across every instance.
/// Assert: size_of::<OrchestratorError>() equals size_of::<usize>() (< 128 bytes), and every accessor and recovery_action() matches the exact contract expectations.
#[test]
fn orchestrator_error_accessors_and_recovery_actions_cover_all_dispositions() {
    // Arrange
    assert_eq!(
        std::mem::size_of::<OrchestratorError>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<OrchestratorError>() < 128);
    let trigger_stage = build_stage_failure_context(StageFailureContextOverrides {
        stage_id: Some(build_stage_id(StageIdConstructorParamsOverrides {
            raw: Some("stage_submit".to_owned()),
        })),
        family: Some(OrchestratorFamilyIdentifier::Submission),
        stage_idempotency_key: None,
    });
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let comp_failed = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        trigger_stage: Some(trigger_stage.clone()),
        run_idempotency_key: Some(Some(run_key)),
        disposition: Some(OrchestratorFailureDisposition::PreEffectFailure),
        compensation_failures: Some(vec![build_compensation_stage_failure(Default::default())]),
        ..Default::default()
    });
    let value_refusal = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        disposition: Some(OrchestratorFailureDisposition::ValueRefusal),
        ..Default::default()
    });
    let pre_effect = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        disposition: Some(OrchestratorFailureDisposition::PreEffectFailure),
        ..Default::default()
    });
    let replayed = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        disposition: Some(OrchestratorFailureDisposition::ReplayedFailure),
        observed_settlement: Some(Some(outcome.clone())),
        ..Default::default()
    });
    let ambiguous = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        disposition: Some(OrchestratorFailureDisposition::AmbiguousInFlightFailure),
        recovered_single_use_inputs: Some(vec![build_recovered_single_use_input(
            RecoveredSingleUseInputParamsOverrides {
                origin: Some(RecoveredInputOrigin::UnexecutedDownstreamStage),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let settled = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        disposition: Some(OrchestratorFailureDisposition::SettledPostEffectFailure),
        ..Default::default()
    });

    // Act & Assert
    assert_eq!(comp_failed.trigger_stage(), &trigger_stage);
    assert_eq!(comp_failed.run_idempotency_key(), Some(&run_key));
    assert_eq!(
        comp_failed.disposition(),
        OrchestratorFailureDisposition::PreEffectFailure
    );
    assert_eq!(comp_failed.observed_settlement(), None);
    assert_eq!(comp_failed.compensation_failures().len(), 1);
    assert_eq!(comp_failed.recovered_single_use_inputs().len(), 0);
    assert_eq!(comp_failed.recovered_single_use_input_count(), 0);
    assert!(!comp_failed.trigger_source().to_string().is_empty());
    assert_eq!(
        comp_failed.recovery_action(),
        OrchestratorRecoveryAction::EscalateToOperatorForReconciliation
    );

    assert_eq!(
        value_refusal.recovery_action(),
        OrchestratorRecoveryAction::InspectTriggeringStageAndRetryWithRecoveredInputs
    );
    assert_eq!(
        pre_effect.recovery_action(),
        OrchestratorRecoveryAction::InspectTriggeringStageAndRetryWithRecoveredInputs
    );
    assert_eq!(replayed.observed_settlement(), Some(&outcome));
    assert_eq!(
        replayed.recovery_action(),
        OrchestratorRecoveryAction::InspectObservedSettlementOutcome
    );
    assert_eq!(ambiguous.recovered_single_use_input_count(), 1);
    assert_eq!(
        ambiguous.recovery_action(),
        OrchestratorRecoveryAction::AwaitLapsedLeaseReconciliation
    );
    assert_eq!(
        settled.recovery_action(),
        OrchestratorRecoveryAction::EscalateToOperatorForReconciliation
    );
} // orchestrator_error_accessors_and_recovery_actions_cover_all_dispositions

/// Covers: SI-10@v2, XA-04@v3, BRANCH-ORCH-ERROR-DOWNCAST-TRIGGER-MATCH, BRANCH-ORCH-ERROR-DOWNCAST-TRIGGER-MISMATCH, BRANCH-ORCH-ERROR-DOWNCAST-COMPENSATION-MATCH, BRANCH-ORCH-ERROR-DOWNCAST-COMPENSATION-ABSENT, BRANCH-ORCH-ERROR-DOWNCAST-COMPENSATION-STAGE-MATCH, BRANCH-ORCH-ERROR-DOWNCAST-COMPENSATION-STAGE-ABSENT, BRANCH-ORCH-ERROR-STD-SOURCE
/// Contract: OrchestratorError recovers triggering and compensation errors by reference in recorded order and by stage identifier without per-family wrappers, and chains the triggering error through std::error::Error::source.
/// Arrange: an OrchestratorError holding a SampleOpaqueFamilyError trigger and three ordered compensation failures (AlternateRuntimeError at stage_comp_1, SampleOpaqueFamilyError code 202 at stage_comp_2, and SampleOpaqueFamilyError code 203 at stage_comp_3), plus an OrchestratorError with empty compensations.
/// Act: invoke downcast_trigger_ref, downcast_compensation_ref, downcast_compensation_for_stage_ref, and Error::source.
/// Assert: matching downcasts return exact expected leading references in recorded order and per-stage references, absent or mismatched lookups return None, and Error::source returns Some matching trigger_source.
#[test]
fn orchestrator_error_downcasts_trigger_and_compensation_sources_by_type_and_stage() {
    // Arrange
    let trigger_err = build_sample_opaque_family_error(SampleOpaqueFamilyErrorOverrides {
        family: Some(OrchestratorFamilyIdentifier::Submission),
        code: Some(10),
    });
    let comp_stage_1 = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_comp_1".to_owned()),
    });
    let comp_stage_2 = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_comp_2".to_owned()),
    });
    let comp_stage_3 = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_comp_3".to_owned()),
    });
    let absent_stage = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_absent".to_owned()),
    });
    let comp_err_1 = AlternateRuntimeError { code: 201 };
    let comp_err_2 = build_sample_opaque_family_error(SampleOpaqueFamilyErrorOverrides {
        family: Some(OrchestratorFamilyIdentifier::Payment),
        code: Some(202),
    });
    let comp_err_3 = build_sample_opaque_family_error(SampleOpaqueFamilyErrorOverrides {
        family: Some(OrchestratorFamilyIdentifier::Payment),
        code: Some(203),
    });
    let err_with_comp = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        trigger_source: Some(Box::new(trigger_err)),
        compensation_failures: Some(vec![
            build_compensation_stage_failure(CompensationStageFailureParamsOverrides {
                stage_id: Some(comp_stage_1.clone()),
                source: Some(Box::new(comp_err_1)),
                ..Default::default()
            }),
            build_compensation_stage_failure(CompensationStageFailureParamsOverrides {
                stage_id: Some(comp_stage_2.clone()),
                source: Some(Box::new(comp_err_2)),
                ..Default::default()
            }),
            build_compensation_stage_failure(CompensationStageFailureParamsOverrides {
                stage_id: Some(comp_stage_3.clone()),
                source: Some(Box::new(comp_err_3)),
                ..Default::default()
            }),
        ]),
        ..Default::default()
    });
    let err_no_comp = build_orchestrator_error(Default::default());

    // Act
    let trigger_hit = err_with_comp.downcast_trigger_ref::<SampleOpaqueFamilyError>();
    let trigger_miss = err_with_comp.downcast_trigger_ref::<AlternateRuntimeError>();
    let comp_first_alt = err_with_comp.downcast_compensation_ref::<AlternateRuntimeError>();
    let comp_first_sample = err_with_comp.downcast_compensation_ref::<SampleOpaqueFamilyError>();
    let comp_absent_empty = err_no_comp.downcast_compensation_ref::<AlternateRuntimeError>();
    let comp_stage_1_hit =
        err_with_comp.downcast_compensation_for_stage_ref::<AlternateRuntimeError>(&comp_stage_1);
    let comp_stage_1_miss =
        err_with_comp.downcast_compensation_for_stage_ref::<SampleOpaqueFamilyError>(&comp_stage_1);
    let comp_stage_2_hit =
        err_with_comp.downcast_compensation_for_stage_ref::<SampleOpaqueFamilyError>(&comp_stage_2);
    let comp_stage_3_hit =
        err_with_comp.downcast_compensation_for_stage_ref::<SampleOpaqueFamilyError>(&comp_stage_3);
    let comp_stage_absent =
        err_with_comp.downcast_compensation_for_stage_ref::<SampleOpaqueFamilyError>(&absent_stage);
    let std_source_text = err_with_comp.source().map(ToString::to_string);

    // Assert
    assert_eq!(trigger_hit, Some(&trigger_err));
    assert_eq!(trigger_miss, None);
    assert_eq!(comp_first_alt, Some(&comp_err_1));
    assert_eq!(comp_first_sample, Some(&comp_err_2));
    assert_eq!(comp_absent_empty, None);
    assert_eq!(comp_stage_1_hit, Some(&comp_err_1));
    assert_eq!(comp_stage_1_miss, None);
    assert_eq!(comp_stage_2_hit, Some(&comp_err_2));
    assert_eq!(comp_stage_3_hit, Some(&comp_err_3));
    assert_eq!(comp_stage_absent, None);
    assert_eq!(std_source_text, Some(trigger_err.to_string()));
} // orchestrator_error_downcasts_trigger_and_compensation_sources_by_type_and_stage

/// Covers: XA-04@v3, BRANCH-ORCH-ERROR-EXTRACT-RECOVERED-INPUTS@v2, BRANCH-ORCH-ERROR-EXTRACT-REPLAYED-EMPTY@v2, BRANCH-ORCH-ERROR-OUTER-EQ, BRANCH-ORCH-ERROR-DEBUG-SECRET-FREE, BRANCH-ORCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: OrchestratorError compares outer fields and recovered form descriptors while ignoring opaque sources, emits secret-free Debug/Display output omitting raw single-use secret bytes, unboxes and moves out all recovered single-use wrappers on non-replayed failures (and cleanly drops unrecovered boxed state), and yields an empty vector on ReplayedFailure.
/// Arrange: two PreEffectFailure OrchestratorError instances with matching outer metadata, distinct opaque sources, and secret-bearing triggering + downstream recovered inputs containing a sentinel marker, plus a ReplayedFailure instance.
/// Act: compare via PartialEq, render Debug/Display strings, consume err_a and replayed via into_recovered_single_use_inputs, and drop unrecovered err_b cleanly.
/// Assert: outer equality holds across distinct opaque sources, Debug/Display omit raw secret bytes while naming attribution and recovery action, non-replayed extraction yields exact moved SingleUseWrappers in order, unrecovered drop completes cleanly, and replayed extraction yields an empty Vec.
#[test]
fn orchestrator_error_extracts_single_use_inputs_and_formats_secret_freely() {
    // Arrange
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 16,
    };
    let form_descriptor = SingleUseFormDescriptor::AssetScoped { secret_form };
    let trigger_secret = b"TRIG_SECRET_BYTE".to_vec();
    let downstream_secret = b"DOWN_SECRET_BYTE".to_vec();

    let expected_trigger_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(trigger_secret.clone()),
                },
            ))),
        });
    let expected_downstream_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(downstream_secret.clone()),
                },
            ))),
        });

    let err_a = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        disposition: Some(OrchestratorFailureDisposition::PreEffectFailure),
        trigger_source: Some(Box::new(build_sample_opaque_family_error(
            SampleOpaqueFamilyErrorOverrides {
                code: Some(1),
                ..Default::default()
            },
        ))),
        recovered_single_use_inputs: Some(vec![
            build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
                stage_id: Some(build_stage_id(StageIdConstructorParamsOverrides {
                    raw: Some("stage_alpha".to_owned()),
                })),
                slot_name: Some(build_slot_name(SlotNameConstructorParamsOverrides {
                    raw: Some("trigger_slot".to_owned()),
                })),
                origin: Some(RecoveredInputOrigin::TriggeringStage),
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(trigger_secret),
                            },
                        ))),
                    },
                )),
            }),
            build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
                stage_id: Some(build_stage_id(StageIdConstructorParamsOverrides {
                    raw: Some("stage_beta".to_owned()),
                })),
                slot_name: Some(build_slot_name(SlotNameConstructorParamsOverrides {
                    raw: Some("downstream_slot".to_owned()),
                })),
                origin: Some(RecoveredInputOrigin::UnexecutedDownstreamStage),
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(downstream_secret),
                            },
                        ))),
                    },
                )),
            }),
        ]),
        ..Default::default()
    });
    let err_b = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        disposition: Some(OrchestratorFailureDisposition::PreEffectFailure),
        trigger_source: Some(Box::new(AlternateRuntimeError { code: 99 })),
        recovered_single_use_inputs: Some(vec![
            build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
                stage_id: Some(build_stage_id(StageIdConstructorParamsOverrides {
                    raw: Some("stage_alpha".to_owned()),
                })),
                slot_name: Some(build_slot_name(SlotNameConstructorParamsOverrides {
                    raw: Some("trigger_slot".to_owned()),
                })),
                origin: Some(RecoveredInputOrigin::TriggeringStage),
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        material: None,
                    },
                )),
            }),
            build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
                stage_id: Some(build_stage_id(StageIdConstructorParamsOverrides {
                    raw: Some("stage_beta".to_owned()),
                })),
                slot_name: Some(build_slot_name(SlotNameConstructorParamsOverrides {
                    raw: Some("downstream_slot".to_owned()),
                })),
                origin: Some(RecoveredInputOrigin::UnexecutedDownstreamStage),
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        material: None,
                    },
                )),
            }),
        ]),
        ..Default::default()
    });
    let replayed = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        disposition: Some(OrchestratorFailureDisposition::ReplayedFailure),
        ..Default::default()
    });

    // Act
    let outer_equal = err_a == err_b;
    let outer_ne_replayed = err_a != replayed;
    let debug_text = format!("{err_a:?}");
    let display_text = err_a.to_string();
    let extracted = err_a.into_recovered_single_use_inputs();
    drop(err_b);
    let replayed_extracted = replayed.into_recovered_single_use_inputs();

    // Assert
    assert!(outer_equal);
    assert!(outer_ne_replayed);
    assert!(!debug_text.contains("TRIG_SECRET_BYTE"));
    assert!(!debug_text.contains("DOWN_SECRET_BYTE"));
    assert!(!display_text.contains("TRIG_SECRET_BYTE"));
    assert!(!display_text.contains("DOWN_SECRET_BYTE"));
    assert!(debug_text.contains("OrchestratorError"));
    assert!(display_text.contains("stage_alpha"));
    assert!(display_text.contains("chain"));
    assert!(display_text.contains("pre_effect_failure"));
    assert!(display_text.contains("inspect_triggering_stage_and_retry_with_recovered_inputs"));
    assert_eq!(replayed_extracted.len(), 0);
    let mut iter = extracted.into_iter();
    match (iter.next(), iter.next(), iter.next()) {
        (Some(first), Some(second), None) => {
            assert_eq!(first.origin(), RecoveredInputOrigin::TriggeringStage);
            assert_eq!(first.into_wrapper(), expected_trigger_wrapper);
            assert_eq!(
                second.origin(),
                RecoveredInputOrigin::UnexecutedDownstreamStage
            );
            assert_eq!(second.into_wrapper(), expected_downstream_wrapper);
        }
        (first, second, third) => {
            assert_eq!(
                (first.is_some(), second.is_some(), third.is_some()),
                (true, true, false),
                "expected exactly two recovered single-use inputs"
            );
        }
    }
} // orchestrator_error_extracts_single_use_inputs_and_formats_secret_freely
