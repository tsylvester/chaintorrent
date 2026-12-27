//! Unit tests for `run_saga` fresh completion, stage failure recovery, reverse compensation, compensation escalation, finalizer failure, and in-flight drain abandonment for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use at_rest_cipher_port::call::AtRestCipherCallDeps;
use at_rest_cipher_port::declaration::{AtRestCipherIdentifier, AtRestCipherOperation};
use at_rest_cipher_port::error::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherError,
    AtRestCipherErrorConstructorParamsOverrides, AtRestCipherRefusalDetail, AtRestReceiptSlot,
    build_at_rest_cipher_error,
};
use at_rest_cipher_port::port_substitute::{
    InMemoryAtRestCipherPortConstructorParamsOverrides, build_in_memory_at_rest_cipher_port,
};
use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use clock_port::declaration::ClockIdentifier;
use clock_port::error::ClockError;
use idempotency_store_port::declaration::{SagaEscalationState, SagaRunLifecycleState};

use crate::error::{
    CompensationStageFailureParamsOverrides, OrchestratorErrorConstructorParamsOverrides,
    OrchestratorFailureDisposition, OrchestratorFamilyIdentifier, OrchestratorRecoveryAction,
    RecoveredInputOrigin, RecoveredSingleUseInputParamsOverrides,
    SlotNameConstructorParamsOverrides, StageFailureContextOverrides,
    build_compensation_stage_failure, build_orchestrator_error, build_recovered_single_use_input,
    build_slot_name, build_stage_failure_context,
};
use crate::fold::{
    FoldedPlanOverrides, FoldedStageOverrides, build_folded_plan, build_folded_stage,
};
use crate::plan_intake::AdmittedMemberSelection;

use super::clock_and_custody::derive_stage_child_key;
use super::interface::{
    SagaCompletionStatus, SagaExecutionMode, SagaExecutionPhase, SagaInternalFailureKind,
    SagaRunnerInternalError,
};
use super::mock::{
    FreshSagaRunInputOverrides, QueuedSingleUseInputOverrides, SagaDrainDeadlineOverrides,
    SagaRunnerDepsOverrides, SagaRunnerInternalErrorOverrides, SagaRunnerParamsOverrides,
    SagaRunnerPayloadOverrides, build_fresh_saga_run_input, build_queued_single_use_input,
    build_saga_at_rest_custody_config, build_saga_drain_deadline, build_saga_runner_deps,
    build_saga_runner_internal_error, build_saga_runner_params, build_saga_runner_payload,
};
use super::run_saga;
use super::test_fixtures::{
    expected_clock_resume_refusal, failing_clock_invocation, make_clock_deps as shared_clock_deps,
    make_store, make_two_stage_compensable_plan, poll_ready, sample_key, stage_id,
    valid_clock_invocation,
};

fn make_clock_deps(
    initial_monotonic_millis: u64,
    auto_step_millis: u64,
) -> clock_port::call::CallClockDeps {
    shared_clock_deps(
        1_700_000_100_000_u64,
        initial_monotonic_millis,
        auto_step_millis,
    )
}

fn make_store_deps_and_custody() -> (
    idempotency_store_port::call::IdempotencyStoreCallDeps,
    super::interface::SagaCustodyConfig,
) {
    let (_, store_deps, custody) = make_store("saga.runner.test");
    (store_deps, custody)
}

fn fresh_payload(
    overrides: FreshSagaRunInputOverrides<'static>,
) -> super::interface::SagaRunnerPayload<'static> {
    build_saga_runner_payload(SagaRunnerPayloadOverrides {
        mode: Some(SagaExecutionMode::FreshRun(Box::new(
            build_fresh_saga_run_input(overrides),
        ))),
    })
}

/// Covers: XA-03@v2, SI-10, XA-10@v3, BRANCH-RUN-FRESH-COMPLETED
/// Contract: `run_saga` executes all forward stages and wired finalizers in topological order and persists `SagaRunLifecycleState::Completed` (`Clear`).
/// Arrange: a two-stage compensable `FoldedPlan`, `ClockPortSubstitute`, `IdempotencyStorePortSubstitute`, and valid forward and finalizer invocations.
/// Act: invoke `run_saga`.
/// Assert: returns `Ok(SagaRunOutput)` with `Finished`, 2 stage outputs, 1 finalizer output, and `Completed`/`Clear` final progress.
#[test]
fn fresh_compensable_saga_completes_forward_and_finalizer_stages() {
    // Arrange
    let clock_deps = make_clock_deps(1_000, 10);
    let (store_deps, custody) = make_store_deps_and_custody();
    let runner_deps = build_saga_runner_deps(
        &clock_deps,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&store_deps)),
            ..Default::default()
        },
    );
    let (s1, s2) = (stage_id("stage_comp"), stage_id("stage_tail"));
    let plan = make_two_stage_compensable_plan(&s1, &s2);
    let params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(sample_key(IdempotencyScopeKind::SagaRun, 0x61)),
            saga_custody: Some(Some(custody)),
            ..Default::default()
        },
    );
    let payload = fresh_payload(FreshSagaRunInputOverrides {
        forward_invocations: Some(BTreeMap::from([
            (s1.clone(), valid_clock_invocation(0x62)),
            (s2.clone(), valid_clock_invocation(0x63)),
        ])),
        finalizer_invocations: Some(BTreeMap::from([(s1.clone(), valid_clock_invocation(0x64))])),
        ..Default::default()
    });

    // Act
    let output = poll_ready(run_saga(&runner_deps, params, payload))
        .expect("fresh compensable saga must succeed");

    // Assert
    assert_eq!(output.completion_status, SagaCompletionStatus::Finished);
    assert_eq!(output.stage_outputs.len(), 2);
    assert_eq!(output.finalizer_outputs.len(), 1);
    let progress = output.final_progress.expect("final progress record");
    assert_eq!(progress.lifecycle_state(), SagaRunLifecycleState::Completed);
    assert_eq!(progress.escalation_state(), SagaEscalationState::Clear);
} // fresh_compensable_saga_completes_forward_and_finalizer_stages

/// Covers: XA-04@v4, SI-10, XA-10@v3, BRANCH-RUN-STAGE-FAILED-NO-PROVISIONAL-COMMITS
/// Contract: a stage failure with zero provisional commits preserves the triggering `ClockError` unchanged with empty `compensation_failures` and recovers queued single-use wrappers.
/// Arrange: a single-stage non-compensable `FoldedPlan`, a failing `ResumeByKey` clock invocation, and one queued single-use input.
/// Act: invoke `run_saga`.
/// Assert: returns `Err(OrchestratorError)` equal to the whole expected outer error, downcasts `trigger_source` to the whole expected `ClockError`, and recovers the wrapper.
#[test]
fn stage_failure_with_zero_provisional_commits_recovers_all_wrappers() {
    // Arrange
    let clock_deps = make_clock_deps(1_000, 0);
    let runner_deps = build_saga_runner_deps(&clock_deps, Default::default());
    let s1 = stage_id("stage_fail");
    let st1 = build_folded_stage(FoldedStageOverrides {
        stage_id: Some(s1.clone()),
        selection: Some(AdmittedMemberSelection::Clock(ClockIdentifier::OsClock)),
        ..Default::default()
    });
    let plan = build_folded_plan(FoldedPlanOverrides {
        topological_stage_order: Some(vec![s1.clone()]),
        stages: Some(BTreeMap::from([(s1.clone(), st1)])),
        ..Default::default()
    });
    let run_key = sample_key(IdempotencyScopeKind::SagaRun, 0x71);
    let stage_key = sample_key(IdempotencyScopeKind::StageExecution, 0x72);
    let params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(run_key),
            ..Default::default()
        },
    );
    let payload = fresh_payload(FreshSagaRunInputOverrides {
        forward_invocations: Some(BTreeMap::from([(
            s1.clone(),
            failing_clock_invocation(0x72),
        )])),
        queued_single_use_inputs: Some(BTreeMap::from([(
            s1.clone(),
            vec![build_queued_single_use_input(Default::default())],
        )])),
        ..Default::default()
    });
    let expected_err = build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
            stage_id: Some(s1.clone()),
            family: Some(OrchestratorFamilyIdentifier::Clock),
            stage_idempotency_key: Some(Some(stage_key)),
        })),
        run_idempotency_key: Some(Some(run_key)),
        disposition: Some(OrchestratorFailureDisposition::ValueRefusal),
        recovered_single_use_inputs: Some(vec![build_recovered_single_use_input(
            RecoveredSingleUseInputParamsOverrides {
                stage_id: Some(s1),
                origin: Some(RecoveredInputOrigin::TriggeringStage),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });

    // Act
    let err = poll_ready(run_saga(&runner_deps, params, payload))
        .expect_err("ResumeByKey clock stage must fail");

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_trigger_ref::<ClockError>(),
        Some(&expected_clock_resume_refusal())
    );
    assert!(err.compensation_failures().is_empty());
    assert_eq!(err.into_recovered_single_use_inputs().len(), 1);
} // stage_failure_with_zero_provisional_commits_recovers_all_wrappers

/// Covers: XA-03@v2, XA-04@v4, SI-10, BRANCH-RUN-STAGE-FAILED-COMPENSATED-CLEANLY, BRANCH-RUN-STAGE-FAILED-WITH-COMPENSATION-FAILURES
/// Contract: a stage failure after provisional commit compensates cleanly with empty `compensation_failures` when wired, or records `CompensationStageFailure` and escalates when compensation is missing.
/// Arrange: a two-stage compensable `FoldedPlan` where stage 1 commits and stage 2 fails, run once with stage 1 compensation wired and once omitted.
/// Act: invoke `run_saga` for both runs.
/// Assert: both match their whole expected `OrchestratorError` and whole `ClockError` trigger, and the escalated run matches whole `SagaRunnerInternalError` (`MissingCompensationInvocation`) with `EscalateToOperatorForReconciliation`.
#[test]
fn stage_failure_after_provisional_commit_compensates_cleanly_or_escalates() {
    // Arrange
    let clock_deps = make_clock_deps(1_000, 10);
    let (store_deps, custody) = make_store_deps_and_custody();
    let runner_deps = build_saga_runner_deps(
        &clock_deps,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&store_deps)),
            ..Default::default()
        },
    );
    let (s1, s2) = (stage_id("stage_comp"), stage_id("stage_fail"));
    let plan = make_two_stage_compensable_plan(&s1, &s2);
    let (clean_key, esc_key) = (
        sample_key(IdempotencyScopeKind::SagaRun, 0x81),
        sample_key(IdempotencyScopeKind::SagaRun, 0x82),
    );
    let clean_params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(clean_key),
            saga_custody: Some(Some(custody.clone())),
            ..Default::default()
        },
    );
    let esc_params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(esc_key),
            saga_custody: Some(Some(custody)),
            ..Default::default()
        },
    );

    // Act
    let err_clean = poll_ready(run_saga(
        &runner_deps,
        clean_params,
        fresh_payload(FreshSagaRunInputOverrides {
            forward_invocations: Some(BTreeMap::from([
                (s1.clone(), valid_clock_invocation(0x83)),
                (s2.clone(), failing_clock_invocation(0x84)),
            ])),
            compensation_invocations: Some(BTreeMap::from([(
                s1.clone(),
                valid_clock_invocation(0x85),
            )])),
            ..Default::default()
        }),
    ))
    .expect_err("stage 2 failure must return OrchestratorError after clean compensation");
    let err_esc = poll_ready(run_saga(
        &runner_deps,
        esc_params,
        fresh_payload(FreshSagaRunInputOverrides {
            forward_invocations: Some(BTreeMap::from([
                (s1.clone(), valid_clock_invocation(0x86)),
                (s2.clone(), failing_clock_invocation(0x87)),
            ])),
            ..Default::default()
        }),
    ))
    .expect_err("missing compensation must record CompensationStageFailure");

    // Assert
    let exp_clock = expected_clock_resume_refusal();
    assert_eq!(
        err_clean,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(s2.clone()),
                family: Some(OrchestratorFamilyIdentifier::Clock),
                stage_idempotency_key: Some(Some(sample_key(
                    IdempotencyScopeKind::StageExecution,
                    0x84
                ))),
            })),
            run_idempotency_key: Some(Some(clean_key)),
            disposition: Some(OrchestratorFailureDisposition::ValueRefusal),
            ..Default::default()
        })
    );
    assert_eq!(
        err_clean.downcast_trigger_ref::<ClockError>(),
        Some(&exp_clock)
    );
    let comp_key =
        derive_stage_child_key(esc_key, IdempotencyScopeKind::SagaCompensation, &s1, 0xB1);
    let exp_comp_internal = build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(SagaInternalFailureKind::MissingCompensationInvocation),
        phase: Some(SagaExecutionPhase::Compensation),
        stage_id: Some(Some(s1.clone())),
        family: Some(Some(OrchestratorFamilyIdentifier::Clock)),
    });
    assert_eq!(
        err_esc,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(s2),
                family: Some(OrchestratorFamilyIdentifier::Clock),
                stage_idempotency_key: Some(Some(sample_key(
                    IdempotencyScopeKind::StageExecution,
                    0x87
                ))),
            })),
            run_idempotency_key: Some(Some(esc_key)),
            disposition: Some(OrchestratorFailureDisposition::ValueRefusal),
            compensation_failures: Some(vec![build_compensation_stage_failure(
                CompensationStageFailureParamsOverrides {
                    stage_id: Some(s1.clone()),
                    family: Some(OrchestratorFamilyIdentifier::Clock),
                    stage_idempotency_key: Some(comp_key),
                    source: Some(Box::new(exp_comp_internal.clone())),
                },
            )]),
            ..Default::default()
        })
    );
    assert_eq!(
        err_esc.downcast_trigger_ref::<ClockError>(),
        Some(&exp_clock)
    );
    assert_eq!(
        err_esc.recovery_action(),
        OrchestratorRecoveryAction::EscalateToOperatorForReconciliation
    );
    assert_eq!(
        err_esc.downcast_compensation_for_stage_ref::<SagaRunnerInternalError>(&s1),
        Some(&exp_comp_internal)
    );
} // stage_failure_after_provisional_commit_compensates_cleanly_or_escalates

/// Covers: XA-03@v2, XA-04@v4, NF-R13, XA-10@v3, BRANCH-RUN-FINALIZER-FAILED, BRANCH-RUN-DRAIN-DEADLINE-ABANDONED-IN-FLIGHT
/// Contract: a missing finalizer fails with `SettledPostEffectFailure` (`MissingFinalizerInvocation`), and an in-flight drain deadline breach abandons without lease renewal (`AmbiguousInFlightFailure`, `AwaitLapsedLeaseReconciliation`).
/// Arrange: a two-stage compensable `FoldedPlan` executed once with omitted finalizers and once with a `4_500` ms `SagaDrainDeadline` exceeded after stage 1 commits.
/// Act: invoke `run_saga` for both runs.
/// Assert: both match their whole expected `OrchestratorError` and whole inner `SagaRunnerInternalError` values.
#[test]
fn finalizer_failure_and_in_flight_drain_abandonment_preserve_unsettled_semantics() {
    // Arrange
    let clock_deps = make_clock_deps(1_000, 5_000);
    let (store_deps, custody) = make_store_deps_and_custody();
    let runner_deps = build_saga_runner_deps(
        &clock_deps,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&store_deps)),
            ..Default::default()
        },
    );
    let (s1, s2) = (stage_id("stage_comp"), stage_id("stage_tail"));
    let plan = make_two_stage_compensable_plan(&s1, &s2);
    let (fin_key, drain_key) = (
        sample_key(IdempotencyScopeKind::SagaRun, 0x91),
        sample_key(IdempotencyScopeKind::SagaRun, 0x92),
    );
    let fin_params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(fin_key),
            saga_custody: Some(Some(custody.clone())),
            ..Default::default()
        },
    );
    let drain_params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(drain_key),
            saga_custody: Some(Some(custody)),
            drain_deadline: Some(Some(build_saga_drain_deadline(
                SagaDrainDeadlineOverrides {
                    deadline_monotonic_millis: Some(4_500),
                },
            ))),
            ..Default::default()
        },
    );

    // Act
    let err_fin = poll_ready(run_saga(
        &runner_deps,
        fin_params,
        fresh_payload(FreshSagaRunInputOverrides {
            forward_invocations: Some(BTreeMap::from([
                (s1.clone(), valid_clock_invocation(0x93)),
                (s2.clone(), valid_clock_invocation(0x94)),
            ])),
            ..Default::default()
        }),
    ))
    .expect_err("missing finalizer must return SettledPostEffectFailure");
    let clock_deps_drain = make_clock_deps(1_000, 1_000);
    let runner_deps_drain = build_saga_runner_deps(
        &clock_deps_drain,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&store_deps)),
            ..Default::default()
        },
    );
    let err_drain = poll_ready(run_saga(
        &runner_deps_drain,
        drain_params,
        fresh_payload(FreshSagaRunInputOverrides {
            forward_invocations: Some(BTreeMap::from([
                (s1.clone(), valid_clock_invocation(0x95)),
                (s2.clone(), valid_clock_invocation(0x96)),
            ])),
            ..Default::default()
        }),
    ))
    .expect_err("elapsed drain after provisional commit must abandon in flight");

    // Assert
    let fin_child_key =
        derive_stage_child_key(fin_key, IdempotencyScopeKind::SagaFinalizer, &s1, 0xB2);
    let exp_fin_int = build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(SagaInternalFailureKind::MissingFinalizerInvocation),
        phase: Some(SagaExecutionPhase::Finalization),
        stage_id: Some(Some(s1.clone())),
        family: Some(Some(OrchestratorFamilyIdentifier::Clock)),
    });
    assert_eq!(
        err_fin,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(s1),
                family: Some(OrchestratorFamilyIdentifier::Clock),
                stage_idempotency_key: Some(fin_child_key),
            })),
            run_idempotency_key: Some(Some(fin_key)),
            disposition: Some(OrchestratorFailureDisposition::SettledPostEffectFailure),
            ..Default::default()
        })
    );
    assert_eq!(
        err_fin.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&exp_fin_int)
    );
    let exp_drain_int = build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(SagaInternalFailureKind::DrainDeadlineElapsed),
        phase: Some(SagaExecutionPhase::DrainAbandoned),
        stage_id: Some(Some(s2.clone())),
        family: Some(Some(OrchestratorFamilyIdentifier::Clock)),
    });
    assert_eq!(
        err_drain,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(s2),
                family: Some(OrchestratorFamilyIdentifier::Clock),
                stage_idempotency_key: Some(None),
            })),
            run_idempotency_key: Some(Some(drain_key)),
            disposition: Some(OrchestratorFailureDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        })
    );
    assert_eq!(
        err_drain.recovery_action(),
        OrchestratorRecoveryAction::AwaitLapsedLeaseReconciliation
    );
    assert_eq!(
        err_drain.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&exp_drain_int)
    );
} // finalizer_failure_and_in_flight_drain_abandonment_preserve_unsettled_semantics

/// Covers: XA-04@v4, SI-10, BRANCH-RUN-AT-REST-CUSTODY-SEAL-REFUSED
/// Contract: `run_saga` preserves an `at-rest-cipher-port` `Seal` refusal of a `MemoryOnly` secret wrapper unchanged and recovers the wrapper by move.
/// Arrange: `InMemoryAtRestCipherPort` wired into `SagaRunnerDeps` and a `DecryptedCredential` (`MemoryOnly`) queued single-use input with `encrypt_in_flight: true`.
/// Act: invoke `run_saga`.
/// Assert: returns `Err(OrchestratorError)` equal to the whole expected outer error, downcasts `trigger_source` to the whole expected `AtRestCipherError`, and recovers the wrapper with matching form descriptor.
#[test]
fn at_rest_seal_refusal_of_memory_only_secret_recovers_wrapper_by_move() {
    // Arrange
    let clock_deps = make_clock_deps(1_000, 0);
    let cipher_port: Arc<dyn at_rest_cipher_port::port::IAtRestCipherPort> =
        Arc::new(build_in_memory_at_rest_cipher_port(
            InMemoryAtRestCipherPortConstructorParamsOverrides::default(),
        ));
    let cipher_deps = AtRestCipherCallDeps {
        members: BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, cipher_port)]),
    };
    let runner_deps = build_saga_runner_deps(
        &clock_deps,
        SagaRunnerDepsOverrides {
            at_rest_cipher: Some(Some(&cipher_deps)),
            ..Default::default()
        },
    );
    let s1 = stage_id("stage_mem_only");
    let plan = build_folded_plan(FoldedPlanOverrides::default());
    let run_key = sample_key(IdempotencyScopeKind::SagaRun, 0x41);
    let params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(run_key),
            at_rest_custody: Some(Some(build_saga_at_rest_custody_config(Default::default()))),
            ..Default::default()
        },
    );
    let mem_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 16,
    };
    let make_mem_wrapper = || {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: mem_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(mem_form),
                    secret_bytes: Some(vec![0x77_u8; 16]),
                },
            ))),
        })
    };
    let wrapper = make_mem_wrapper();
    let expected_form = wrapper.form_descriptor();
    let queued = build_queued_single_use_input(QueuedSingleUseInputOverrides {
        custody_slot_index: Some(0),
        encrypt_in_flight: Some(true),
        wrapper: Some(wrapper),
        ..Default::default()
    });
    let payload = fresh_payload(FreshSagaRunInputOverrides {
        queued_single_use_inputs: Some(BTreeMap::from([(s1.clone(), vec![queued])])),
        ..Default::default()
    });
    let stage_key =
        derive_stage_child_key(run_key, IdempotencyScopeKind::StageExecution, &s1, 0xA1);
    let expected_rec = build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
        stage_id: Some(s1.clone()),
        slot_name: Some(build_slot_name(SlotNameConstructorParamsOverrides {
            raw: Some("single_use_input".to_owned()),
        })),
        origin: Some(RecoveredInputOrigin::TriggeringStage),
        wrapper: Some(make_mem_wrapper()),
    });
    let expected_cipher_err =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            operation: Some(AtRestCipherOperation::Seal),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::PlaintextSubject,
                },
            )),
            recoverable_input: Some(None),
        });

    // Act
    let err = poll_ready(run_saga(&runner_deps, params, payload))
        .expect_err("MemoryOnly single-use secret must be refused by at-rest cipher");

    // Assert
    assert_eq!(
        err,
        build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
            trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
                stage_id: Some(s1),
                family: Some(OrchestratorFamilyIdentifier::AtRestCipher),
                stage_idempotency_key: Some(stage_key),
            })),
            run_idempotency_key: Some(Some(run_key)),
            disposition: Some(OrchestratorFailureDisposition::ValueRefusal),
            recovered_single_use_inputs: Some(vec![expected_rec]),
            ..Default::default()
        })
    );
    assert_eq!(
        err.downcast_trigger_ref::<AtRestCipherError>(),
        Some(&expected_cipher_err)
    );
    let recovered = err.into_recovered_single_use_inputs();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].form_descriptor(), expected_form);
} // at_rest_seal_refusal_of_memory_only_secret_recovers_wrapper_by_move
