//! Unit tests covering full lock/service host mutations, lock TTL overflow refusal, post-effect crash, and post-settlement verification failure plus durable replay on `ILifecyclePort::invoke` for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};

use crate::declaration::{
    LifecycleFamilyInput, LifecycleFamilyOutput, LifecycleInvocationEnvelope, LifecycleLockStatus,
    LifecycleOperationKind, LifecycleOutcomeProductReceiptParams, LifecycleOutcomeView,
    LifecyclePrimaryMutationOperation, LifecycleSagaCompletionOperation,
    LifecycleServiceOutcomeView, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec, LifecycleStagePlanParams,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_stage_plan_params,
};
use crate::error::{LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition};
use crate::port::{ILifecyclePort, LifecyclePayload, LifecyclePortParams};

use super::test::poll_ready;
use super::test_invoke_faults_and_custody::{
    expected_post_custody_member_err, expected_pre_custody_member_err, lock_cmd, lock_plan,
    service_cmd, unique_key, unique_key_at, unit,
};
use crate::port_substitute::{
    LifecyclePortSubstituteConstructorParamsOverrides, LifecycleSubstituteMemberError,
    LifecycleSubstituteState, TransitionLifecycleSubstituteStateParams,
    TransitionLifecycleSubstituteStatePayload, build_lifecycle_port_substitute,
};

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-INVOKE-HOST-MUTATION-AND-POST-EFFECT-FAULTS-OR-SETTLE
/// Contract: invoke executes lock and Compensable/Resumable service state transitions, refuses lock TTL u64 overflow, aborts ahead of settle under PostEffectCrashBeforeSettle, and raises SettledPostEffectFailure under SettledPostEffectVerificationFailed while leaving durable replay settled.
/// Arrange: Healthy substitute exercising full service lifecycle, an overflow-positioned substitute near u64::MAX for AcquireLock TTL overflow, and PostEffectCrashBeforeSettle and SettledPostEffectVerificationFailed states.
/// Act: run InstallService(Compensable) -> FinalizeService -> EnableService -> StartService -> RestartService -> StopService -> RemoveService, AcquireLock -> ReleaseLock, AcquireLock TTL overflow, post-effect crash, and post-settle verification failure followed by ResumeByKey replay.
/// Assert: every emitted outcome matches exact registration/runtime/lock states, AcquireLock TTL overflow yields exact PreEffectFailure DeadlineArithmeticOverflow, PostEffectCrashBeforeSettle yields exact AmbiguousInFlightFailure, and SettledPostEffectVerificationFailed yields exact SettledPostEffectFailure while ResumeByKey replays the settled ProvisionalPendingFinalize outcome.
#[test]
fn invoke_executes_host_mutations_and_post_effect_faults() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());
    let svc_u = unit("lifecycle.full");
    let tok = FencingToken::initial();

    // Act — Compensable Install (enable_on_boot = false) -> Finalize -> Enable -> Start -> Restart -> Stop -> Remove
    let install_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let out_install = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: install_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x20, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::InstallService,
                    svc_u.clone(),
                    false,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))??;

    let finalize_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::FinalizeService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let out_finalize = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: finalize_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x21, ExecutionIdempotencyScopeKind::SagaFinalizer)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::FinalizeService,
                    svc_u.clone(),
                    false,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))??;

    let enable_plan = lock_plan(LifecyclePrimaryMutationOperation::EnableService);
    let out_enable = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: enable_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x22, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::EnableService,
                    svc_u.clone(),
                    true,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))??;

    let start_plan = lock_plan(LifecyclePrimaryMutationOperation::StartService);
    let out_start = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: start_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x23, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::StartService,
                    svc_u.clone(),
                    true,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))??;

    let restart_plan = lock_plan(LifecyclePrimaryMutationOperation::RestartService);
    let out_restart = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: restart_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x2A, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::RestartService,
                    svc_u.clone(),
                    true,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))??;

    let stop_plan = lock_plan(LifecyclePrimaryMutationOperation::StopService);
    let out_stop = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: stop_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x24, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::StopService,
                    svc_u.clone(),
                    true,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))??;

    let remove_plan = lock_plan(LifecyclePrimaryMutationOperation::RemoveService);
    let out_remove = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: remove_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x25, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(LifecycleOperationKind::RemoveService, svc_u, false, tok),
                authorization: None,
            }),
        },
    ))??;

    // Act — AcquireLock + ReleaseLock + AcquireLock TTL overflow
    let acquire_plan = lock_plan(LifecyclePrimaryMutationOperation::AcquireLock);
    let release_plan = lock_plan(LifecyclePrimaryMutationOperation::ReleaseLock);
    let lock_u = unit("mut.lock");
    let out_acq = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: acquire_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x26, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: lock_cmd(
                    LifecycleOperationKind::AcquireLock,
                    lock_u.clone(),
                    5_000,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))??;
    let out_rel = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: release_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x27, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: lock_cmd(LifecycleOperationKind::ReleaseLock, lock_u, 5_000, tok),
                authorization: None,
            }),
        },
    ))??;

    let near_max_now = u64::MAX.saturating_sub(100_000);
    let overflow_ttl = 200_000_u64;
    let overflow_sub =
        build_lifecycle_port_substitute(LifecyclePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(near_max_now),
            ..Default::default()
        });
    let err_ttl_overflow = poll_ready(overflow_sub.invoke(
        LifecyclePortParams {
            plan_params: acquire_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key_at(
                0x2B,
                ExecutionIdempotencyScopeKind::StageExecution,
                near_max_now,
            )?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: lock_cmd(
                    LifecycleOperationKind::AcquireLock,
                    unit("overflow.lock"),
                    overflow_ttl,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("lock TTL u64 overflow returns PreEffectFailure")?;

    // Act — PostEffectCrashBeforeSettle & SettledPostEffectVerificationFailed + durable settled replay
    let _ = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::PostEffectCrashBeforeSettle,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let err_crash_settle = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: install_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x28, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::InstallService,
                    unit("crash.settle.svc"),
                    true,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("crash before settle returns AmbiguousInFlightFailure")?;

    let _ = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::SettledPostEffectVerificationFailed,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let key_post_verify = unique_key(0x29, ExecutionIdempotencyScopeKind::StageExecution)?;
    let err_post_verify = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: install_plan,
        },
        LifecyclePayload {
            idempotency_key: key_post_verify,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::InstallService,
                    unit("post.verify.svc"),
                    true,
                    tok,
                ),
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("post-settlement verification failure")?;
    let _ = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::Healthy,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let out_post_verify_replay = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: install_plan,
        },
        LifecyclePayload {
            idempotency_key: key_post_verify,
            envelope: LifecycleInvocationEnvelope::ResumeByKey,
        },
    ))??;

    // Assert
    let decode_svc = |plan: LifecycleStagePlanParams,
                      out: LifecycleFamilyOutput|
     -> Result<LifecycleServiceOutcomeView, Box<dyn Error>> {
        match out
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: plan.computed_outcome_form(),
            })? {
            LifecycleOutcomeView::ServiceOutcome(v) => Ok(v),
            LifecycleOutcomeView::LockOutcome(_) => Err("expected service outcome".into()),
        }
    };
    let v_install = decode_svc(install_plan, out_install)?;
    assert!(v_install.provisional);
    assert_eq!(
        v_install.registration_state,
        LifecycleServiceRegistrationState::ProvisionalPendingFinalize
    );
    let v_finalize = decode_svc(finalize_plan, out_finalize)?;
    assert!(!v_finalize.provisional);
    assert_eq!(
        v_finalize.registration_state,
        LifecycleServiceRegistrationState::InstalledDisabled
    );
    let v_enable = decode_svc(enable_plan, out_enable)?;
    assert_eq!(
        v_enable.registration_state,
        LifecycleServiceRegistrationState::InstalledEnabled
    );
    let v_start = decode_svc(start_plan, out_start)?;
    assert_eq!(v_start.runtime_state, LifecycleServiceRuntimeState::Running);
    let v_restart = decode_svc(restart_plan, out_restart)?;
    assert_eq!(
        v_restart.registration_state,
        LifecycleServiceRegistrationState::InstalledEnabled
    );
    assert_eq!(
        v_restart.runtime_state,
        LifecycleServiceRuntimeState::Running
    );
    let v_stop = decode_svc(stop_plan, out_stop)?;
    assert_eq!(v_stop.runtime_state, LifecycleServiceRuntimeState::Stopped);
    let v_remove = decode_svc(remove_plan, out_remove)?;
    assert_eq!(
        v_remove.registration_state,
        LifecycleServiceRegistrationState::NotInstalled
    );
    assert!(v_remove.active_binary_commitment.is_none());

    let decode_lock = |plan: LifecycleStagePlanParams,
                       out: LifecycleFamilyOutput|
     -> Result<LifecycleLockStatus, Box<dyn Error>> {
        match out
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: plan.computed_outcome_form(),
            })? {
            LifecycleOutcomeView::LockOutcome(v) => Ok(v.lock_status),
            LifecycleOutcomeView::ServiceOutcome(_) => Err("expected lock outcome".into()),
        }
    };
    assert_eq!(
        decode_lock(acquire_plan, out_acq)?,
        LifecycleLockStatus::HeldByCaller
    );
    assert_eq!(
        decode_lock(release_plan, out_rel)?,
        LifecycleLockStatus::Unlocked
    );

    assert_eq!(
        err_ttl_overflow,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::PreEffectFailure,
            LifecycleSubstituteMemberError::DeadlineArithmeticOverflow {
                current_unix_millis: near_max_now,
                duration_millis: overflow_ttl,
            },
            None,
        )
    );
    assert_eq!(
        err_ttl_overflow.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::DeadlineArithmeticOverflow {
                current_unix_millis: near_max_now,
                duration_millis: overflow_ttl,
            }
        )
    );
    assert_eq!(err_ttl_overflow.into_unconsumed_authorization(), None);

    assert_eq!(
        err_crash_settle,
        expected_post_custody_member_err(
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            LifecycleSubstituteMemberError::InFlightInterruptedBeforeSettle {
                operation: LifecycleOperationKind::InstallService,
            },
        )
    );
    assert_eq!(
        err_crash_settle.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::InFlightInterruptedBeforeSettle {
                operation: LifecycleOperationKind::InstallService,
            }
        )
    );
    assert_eq!(err_crash_settle.into_unconsumed_authorization(), None);

    assert_eq!(
        err_post_verify,
        expected_post_custody_member_err(
            LifecyclePostCustodyDisposition::SettledPostEffect,
            LifecycleSubstituteMemberError::PostSettlementVerificationFailed {
                operation: LifecycleOperationKind::InstallService,
            },
        )
    );
    assert_eq!(
        err_post_verify.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::PostSettlementVerificationFailed {
                operation: LifecycleOperationKind::InstallService,
            }
        )
    );
    assert_eq!(err_post_verify.into_unconsumed_authorization(), None);

    let v_post_verify_replay = decode_svc(install_plan, out_post_verify_replay)?;
    assert!(v_post_verify_replay.provisional);
    assert_eq!(
        v_post_verify_replay.registration_state,
        LifecycleServiceRegistrationState::ProvisionalPendingFinalize
    );
    assert_eq!(
        v_post_verify_replay.runtime_state,
        LifecycleServiceRuntimeState::Stopped
    );
    assert_eq!(
        v_post_verify_replay.service_unit_id,
        unit("post.verify.svc")
    );
    Ok(())
} // invoke_executes_host_mutations_and_post_effect_faults
