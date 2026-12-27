//! Unit tests for `run_saga` preflight bounds/config refusals, clock failure, initial grant failure, at-rest custody seal refusal, pre-effect drain abandonment, and missing stage invocation for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, StageIdempotencyKey};
use clock_port::call::CallClockDeps;
use clock_port::declaration::ClockIdentifier;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    ClockRefusalDetail, build_clock_error,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, IdempotencyStoreRefusalDetail, build_idempotency_store_error,
};

use crate::error::{
    OrchestratorError, OrchestratorErrorConstructorParamsOverrides, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, RecoveredInputOrigin,
    RecoveredSingleUseInputParamsOverrides, StageFailureContextOverrides, StageId,
    build_orchestrator_error, build_recovered_single_use_input, build_stage_failure_context,
};
use crate::fold::{
    FoldedPlanOverrides, FoldedStageOverrides, build_folded_plan, build_folded_stage,
};

use super::interface::{
    MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE, QueuedSingleUseInputMap, SagaExecutionMode,
    SagaExecutionPhase, SagaInternalFailureKind, SagaRunnerInternalError, SagaRunnerPayload,
};
use super::mock::{
    FreshSagaRunInputOverrides, QueuedSingleUseInputOverrides, SagaDrainDeadlineOverrides,
    SagaRunnerDepsOverrides, SagaRunnerInternalErrorOverrides, SagaRunnerParamsOverrides,
    SagaRunnerPayloadOverrides, build_fresh_saga_run_input, build_queued_single_use_input,
    build_reconcile_lapsed_saga_input, build_saga_custody_config, build_saga_drain_deadline,
    build_saga_runner_deps, build_saga_runner_internal_error, build_saga_runner_params,
    build_saga_runner_payload,
};
use super::run_saga;
use super::test_fixtures::{
    make_clock_deps as shared_clock_deps, make_single_comp_plan as make_compensable_plan,
    poll_ready, sample_key, stage_id,
};

fn saga_run_key(tag: u8) -> StageIdempotencyKey {
    sample_key(IdempotencyScopeKind::SagaRun, tag)
}

fn make_clock_deps(initial_monotonic_millis: u64) -> CallClockDeps {
    shared_clock_deps(1_700_000_100_000_u64, initial_monotonic_millis, 0)
}

fn fresh_queued_payload(queued: QueuedSingleUseInputMap) -> SagaRunnerPayload<'static> {
    build_saga_runner_payload(SagaRunnerPayloadOverrides {
        mode: Some(SagaExecutionMode::FreshRun(Box::new(
            build_fresh_saga_run_input(FreshSagaRunInputOverrides {
                queued_single_use_inputs: Some(queued),
                ..Default::default()
            }),
        ))),
    })
}

fn expected_err(
    run_key: StageIdempotencyKey,
    trigger_stage_id: &str,
    family: OrchestratorFamilyIdentifier,
    stage_key: Option<StageIdempotencyKey>,
    disposition: OrchestratorFailureDisposition,
    recovered: Vec<crate::error::RecoveredSingleUseInput>,
) -> OrchestratorError {
    build_orchestrator_error(OrchestratorErrorConstructorParamsOverrides {
        trigger_stage: Some(build_stage_failure_context(StageFailureContextOverrides {
            stage_id: Some(stage_id(trigger_stage_id)),
            family: Some(family),
            stage_idempotency_key: Some(stage_key),
        })),
        run_idempotency_key: Some(Some(run_key)),
        disposition: Some(disposition),
        recovered_single_use_inputs: Some(recovered),
        ..Default::default()
    })
}

fn rec_input(sid: &StageId, origin: RecoveredInputOrigin) -> crate::error::RecoveredSingleUseInput {
    build_recovered_single_use_input(RecoveredSingleUseInputParamsOverrides {
        stage_id: Some(sid.clone()),
        origin: Some(origin),
        ..Default::default()
    })
}

fn internal_err(
    kind: SagaInternalFailureKind,
    phase: SagaExecutionPhase,
    sid: Option<StageId>,
    family: Option<OrchestratorFamilyIdentifier>,
) -> SagaRunnerInternalError {
    build_saga_runner_internal_error(SagaRunnerInternalErrorOverrides {
        kind: Some(kind),
        phase: Some(phase),
        stage_id: Some(sid),
        family: Some(family),
    })
}

/// Covers: XA-03@v2, XA-04@v4, SI-10, BRANCH-RUN-PREFLIGHT-BOUNDS-OR-CUSTODY-CONFIG-REFUSED
/// Contract: `run_saga` refuses missing saga custody config (fresh or reconcile), oversized queued single-use inputs, and missing at-rest cipher config before any side effect.
/// Arrange: unwired custody deps, a compensable plan, an oversized queued input list (`MAX + 1`), and an `encrypt_in_flight` queued input without cipher config.
/// Act: invoke `run_saga` across all four preflight refusal cases.
/// Assert: each returns `Err(OrchestratorError)` matching the whole expected outer error and whole inner `SagaRunnerInternalError`.
#[test]
fn preflight_refuses_missing_custody_configs_and_queued_input_limit() {
    // Arrange
    let clock_deps = make_clock_deps(1_000);
    let runner_deps = build_saga_runner_deps(&clock_deps, Default::default());
    let s1 = stage_id("stage_comp");
    let comp_plan = make_compensable_plan(&s1);
    let (key_store, key_other) = (saga_run_key(0x11), saga_run_key(0x12));
    let params_no_store = build_saga_runner_params(
        &comp_plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(key_store),
            ..Default::default()
        },
    );
    let reconcile_payload = build_saga_runner_payload(SagaRunnerPayloadOverrides {
        mode: Some(SagaExecutionMode::ReconcileLapsed(Box::new(
            build_reconcile_lapsed_saga_input(Default::default()),
        ))),
    });
    let oversized_items: Vec<_> = (0..=MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE)
        .map(|idx| {
            build_queued_single_use_input(QueuedSingleUseInputOverrides {
                custody_slot_index: Some(u16::try_from(idx).unwrap_or(0)),
                ..Default::default()
            })
        })
        .collect();
    let non_comp_plan = build_folded_plan(FoldedPlanOverrides::default());
    let params_non_comp = build_saga_runner_params(
        &non_comp_plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(key_other),
            ..Default::default()
        },
    );
    let encrypt_queued = build_queued_single_use_input(QueuedSingleUseInputOverrides {
        encrypt_in_flight: Some(true),
        ..Default::default()
    });

    // Act
    let err_missing_store = poll_ready(run_saga(
        &runner_deps,
        params_no_store.clone(),
        build_saga_runner_payload(Default::default()),
    ))
    .expect_err("compensable plan without store must refuse");
    let err_reconcile_no_store =
        poll_ready(run_saga(&runner_deps, params_no_store, reconcile_payload))
            .expect_err("reconcile without store must refuse");
    let err_oversized = poll_ready(run_saga(
        &runner_deps,
        params_non_comp.clone(),
        fresh_queued_payload(BTreeMap::from([(s1.clone(), oversized_items)])),
    ))
    .expect_err("oversized queued inputs must refuse");
    let err_missing_cipher = poll_ready(run_saga(
        &runner_deps,
        params_non_comp,
        fresh_queued_payload(BTreeMap::from([(s1.clone(), vec![encrypt_queued])])),
    ))
    .expect_err("encrypt_in_flight without cipher config must refuse");

    // Assert
    let exp_store_int = internal_err(
        SagaInternalFailureKind::MissingSagaCustodyConfig,
        SagaExecutionPhase::Preflight,
        None,
        Some(OrchestratorFamilyIdentifier::IdempotencyStore),
    );
    let exp_store_outer = expected_err(
        key_store,
        "saga_runner",
        OrchestratorFamilyIdentifier::IdempotencyStore,
        None,
        OrchestratorFailureDisposition::PreEffectFailure,
        Vec::new(),
    );
    assert_eq!(err_missing_store, exp_store_outer);
    assert_eq!(
        err_missing_store.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&exp_store_int)
    );
    assert_eq!(err_reconcile_no_store, exp_store_outer);
    assert_eq!(
        err_reconcile_no_store.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&exp_store_int)
    );
    let exp_oversized_rec: Vec<_> = (0..=MAX_QUEUED_SINGLE_USE_INPUTS_PER_STAGE)
        .map(|_| rec_input(&s1, RecoveredInputOrigin::UnexecutedDownstreamStage))
        .collect();
    assert_eq!(
        err_oversized,
        expected_err(
            key_other,
            "stage_comp",
            OrchestratorFamilyIdentifier::IdempotencyStore,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
            exp_oversized_rec,
        )
    );
    assert_eq!(
        err_oversized.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&internal_err(
            SagaInternalFailureKind::QueuedSingleUseLimitExceeded,
            SagaExecutionPhase::Preflight,
            Some(s1.clone()),
            None,
        ))
    );
    assert_eq!(
        err_missing_cipher,
        expected_err(
            key_other,
            "saga_runner",
            OrchestratorFamilyIdentifier::AtRestCipher,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
            vec![rec_input(
                &s1,
                RecoveredInputOrigin::UnexecutedDownstreamStage
            )],
        )
    );
    assert_eq!(
        err_missing_cipher.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&internal_err(
            SagaInternalFailureKind::MissingAtRestCipherConfig,
            SagaExecutionPhase::Preflight,
            None,
            Some(OrchestratorFamilyIdentifier::AtRestCipher),
        ))
    );
} // preflight_refuses_missing_custody_configs_and_queued_input_limit

/// Covers: XA-04@v4, SI-10, XA-10@v3, BRANCH-RUN-CLOCK-FAILURE-OR-DECODE-REFUSED
/// Contract: `run_saga` preserves an unwired `clock-port` `ClockError` unchanged in `trigger_source` under `PreEffectFailure` and recovers all queued single-use wrappers.
/// Arrange: an empty `CallClockDeps` member map, default `FoldedPlan`, and one queued single-use input on `stage_clock`.
/// Act: invoke `run_saga`.
/// Assert: returns `Err(OrchestratorError)` equal to the whole expected outer error, downcasts `trigger_source` to the whole expected `ClockError`, and recovers the queued wrapper.
#[test]
fn clock_member_failure_preserves_clock_error_and_recovers_queued_wrappers() {
    // Arrange
    let empty_clock_deps = CallClockDeps {
        members: BTreeMap::new(),
    };
    let runner_deps = build_saga_runner_deps(&empty_clock_deps, Default::default());
    let plan = build_folded_plan(FoldedPlanOverrides::default());
    let run_key = saga_run_key(0x21);
    let params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(run_key),
            ..Default::default()
        },
    );
    let s1 = stage_id("stage_clock");
    let payload = fresh_queued_payload(BTreeMap::from([(
        s1.clone(),
        vec![build_queued_single_use_input(Default::default())],
    )]));
    let expected_clock_err = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::ValueRefusal),
        cause: Some(ClockErrorCause::RefusalDetail(
            ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            },
        )),
    });

    // Act
    let err = poll_ready(run_saga(&runner_deps, params, payload))
        .expect_err("unwired clock member must fail");

    // Assert
    assert_eq!(
        err,
        expected_err(
            run_key,
            "saga_runner",
            OrchestratorFamilyIdentifier::Clock,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
            vec![rec_input(
                &s1,
                RecoveredInputOrigin::UnexecutedDownstreamStage
            )],
        )
    );
    assert_eq!(
        err.downcast_trigger_ref::<ClockError>(),
        Some(&expected_clock_err)
    );
    assert_eq!(err.into_recovered_single_use_inputs().len(), 1);
} // clock_member_failure_preserves_clock_error_and_recovers_queued_wrappers

/// Covers: XA-03@v2, XA-04@v4, BRANCH-RUN-SAGA-INITIAL-GRANT-OR-CHECKPOINT-FAILED
/// Contract: `run_saga` preserves an initial `SagaRun` checkpoint `IdempotencyStoreError` unchanged in `trigger_source`.
/// Arrange: wired `ClockPortSubstitute`, empty `IdempotencyStoreCallDeps`, and a compensable `FoldedPlan`.
/// Act: invoke `run_saga`.
/// Assert: returns `Err(OrchestratorError)` equal to the whole expected outer error and downcasts `trigger_source` to the whole expected `IdempotencyStoreError`.
#[test]
fn initial_saga_grant_failure_preserves_idempotency_store_error() {
    // Arrange
    let clock_deps = make_clock_deps(1_000);
    let empty_store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::new(),
    };
    let runner_deps = build_saga_runner_deps(
        &clock_deps,
        SagaRunnerDepsOverrides {
            idempotency_store: Some(Some(&empty_store_deps)),
            ..Default::default()
        },
    );
    let s1 = stage_id("stage_comp");
    let plan = make_compensable_plan(&s1);
    let run_key = saga_run_key(0x31);
    let params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(run_key),
            saga_custody: Some(Some(build_saga_custody_config(Default::default()))),
            ..Default::default()
        },
    );
    let expected_store_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
        member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
        )),
        ..Default::default()
    });

    // Act
    let err = poll_ready(run_saga(
        &runner_deps,
        params,
        build_saga_runner_payload(Default::default()),
    ))
    .expect_err("unwired store member must fail initial grant");

    // Assert
    assert_eq!(
        err,
        expected_err(
            run_key,
            "saga_runner",
            OrchestratorFamilyIdentifier::IdempotencyStore,
            None,
            OrchestratorFailureDisposition::ValueRefusal,
            Vec::new(),
        )
    );
    assert_eq!(
        err.downcast_trigger_ref::<IdempotencyStoreError>(),
        Some(&expected_store_err)
    );
} // initial_saga_grant_failure_preserves_idempotency_store_error

/// Covers: NF-R13, XA-04@v4, XA-10@v3, BRANCH-RUN-DRAIN-DEADLINE-ABANDONED-PRE-EFFECT, BRANCH-RUN-MISSING-STAGE-DEPS-OR-INVOCATION
/// Contract: an elapsed pre-effect drain deadline abandons with `DrainDeadlineElapsed` and recovers triggering/downstream wrappers, and a missing forward invocation fails pre-effect with `MissingStageInvocation`.
/// Arrange: a two-stage `FoldedPlan`, a `ClockPortSubstitute` at `10_000` ms, a `5_000` ms `SagaDrainDeadline` case, and a no-deadline missing-invocation case.
/// Act: invoke `run_saga` on both cases.
/// Assert: both return whole expected `OrchestratorError` and `SagaRunnerInternalError` values with exact `TriggeringStage` and `UnexecutedDownstreamStage` single-use recovery.
#[test]
fn pre_effect_drain_abandonment_and_missing_stage_invocation_recover_wrappers() {
    // Arrange
    let (s1, s2) = (stage_id("stage_first"), stage_id("stage_second"));
    let stage1 = build_folded_stage(FoldedStageOverrides {
        stage_id: Some(s1.clone()),
        ..Default::default()
    });
    let stage2 = build_folded_stage(FoldedStageOverrides {
        stage_id: Some(s2.clone()),
        ..Default::default()
    });
    let family1 = stage1.family();
    let plan = build_folded_plan(FoldedPlanOverrides {
        topological_stage_order: Some(vec![s1.clone(), s2.clone()]),
        stages: Some(BTreeMap::from([(s1.clone(), stage1), (s2.clone(), stage2)])),
        ..Default::default()
    });
    let clock_deps = make_clock_deps(10_000);
    let runner_deps = build_saga_runner_deps(&clock_deps, Default::default());
    let (key_drain, key_missing) = (saga_run_key(0x51), saga_run_key(0x52));
    let drain_params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(key_drain),
            drain_deadline: Some(Some(build_saga_drain_deadline(
                SagaDrainDeadlineOverrides {
                    deadline_monotonic_millis: Some(5_000),
                },
            ))),
            ..Default::default()
        },
    );
    let no_drain_params = build_saga_runner_params(
        &plan,
        SagaRunnerParamsOverrides {
            run_idempotency_key: Some(key_missing),
            drain_deadline: Some(None),
            ..Default::default()
        },
    );

    // Act
    let err_drain = poll_ready(run_saga(
        &runner_deps,
        drain_params,
        fresh_queued_payload(BTreeMap::from([
            (
                s1.clone(),
                vec![build_queued_single_use_input(Default::default())],
            ),
            (
                s2.clone(),
                vec![build_queued_single_use_input(Default::default())],
            ),
        ])),
    ))
    .expect_err("elapsed drain deadline must abandon pre-effect");
    let err_missing = poll_ready(run_saga(
        &runner_deps,
        no_drain_params,
        fresh_queued_payload(BTreeMap::from([(
            s1.clone(),
            vec![build_queued_single_use_input(Default::default())],
        )])),
    ))
    .expect_err("missing forward invocation must fail pre-effect");

    // Assert
    assert_eq!(
        err_drain,
        expected_err(
            key_drain,
            "stage_first",
            family1,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
            vec![
                rec_input(&s1, RecoveredInputOrigin::TriggeringStage),
                rec_input(&s2, RecoveredInputOrigin::UnexecutedDownstreamStage),
            ],
        )
    );
    assert_eq!(
        err_drain.recovery_action(),
        OrchestratorRecoveryAction::InspectTriggeringStageAndRetryWithRecoveredInputs
    );
    assert_eq!(
        err_drain.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&internal_err(
            SagaInternalFailureKind::DrainDeadlineElapsed,
            SagaExecutionPhase::DrainAbandoned,
            Some(s1.clone()),
            Some(family1),
        ))
    );
    let drain_recovered = err_drain.into_recovered_single_use_inputs();
    assert_eq!(drain_recovered.len(), 2);
    assert_eq!(
        drain_recovered[0].origin(),
        RecoveredInputOrigin::TriggeringStage
    );
    assert_eq!(
        drain_recovered[1].origin(),
        RecoveredInputOrigin::UnexecutedDownstreamStage
    );
    assert_eq!(
        err_missing,
        expected_err(
            key_missing,
            "stage_first",
            family1,
            None,
            OrchestratorFailureDisposition::PreEffectFailure,
            vec![rec_input(&s1, RecoveredInputOrigin::TriggeringStage)],
        )
    );
    assert_eq!(
        err_missing.downcast_trigger_ref::<SagaRunnerInternalError>(),
        Some(&internal_err(
            SagaInternalFailureKind::MissingStageInvocation,
            SagaExecutionPhase::Forward,
            Some(s1),
            Some(family1),
        ))
    );
    assert_eq!(err_missing.into_recovered_single_use_inputs().len(), 1);
} // pre_effect_drain_abandonment_and_missing_stage_invocation_recover_wrappers
