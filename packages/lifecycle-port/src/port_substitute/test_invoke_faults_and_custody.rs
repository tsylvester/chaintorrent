//! Unit tests covering durable store replay, custody refusals, and post-custody crash-before-effect on `ILifecyclePort::invoke` for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
};

use crate::declaration::{
    LifecycleCommandProduct, LifecycleCommandProductConstructorParamsOverrides,
    LifecycleCommandView, LifecycleFamilyInput, LifecycleInvocationEnvelope,
    LifecycleLockCommandViewOverrides, LifecycleOperationKind, LifecyclePrimaryMutationOperation,
    LifecycleServiceCommandViewOverrides, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParamsOverrides,
    LifecycleUnitName, LifecycleUnitNameConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_command_product,
    build_lifecycle_lock_command_view, build_lifecycle_service_command_view,
    build_lifecycle_stage_plan_params, build_lifecycle_unit_name,
    build_single_use_lifecycle_authorization_product,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::port::{ILifecyclePort, LifecyclePayload, LifecyclePortParams};

use super::test::poll_ready;
use crate::port_substitute::{
    AdvanceLifecycleSubstituteClockParams, AdvanceLifecycleSubstituteClockPayload,
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, LifecycleSubstituteMemberError,
    LifecycleSubstituteState, TransitionLifecycleSubstituteStateParams,
    TransitionLifecycleSubstituteStatePayload, build_lifecycle_port_substitute,
};

pub(super) fn unique_key(
    tag: u8,
    scope: ExecutionIdempotencyScopeKind,
) -> Result<ExecutionStageIdempotencyKey, Box<dyn Error>> {
    unique_key_at(tag, scope, DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS)
}

pub(super) fn unique_key_at(
    tag: u8,
    scope: ExecutionIdempotencyScopeKind,
    issued_at_unix_millis: u64,
) -> Result<ExecutionStageIdempotencyKey, Box<dyn Error>> {
    Ok(ExecutionStageIdempotencyKey::try_new(
        ExecutionStageIdempotencyKeyConstructorParams {
            scope_kind: scope,
            correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [tag.wrapping_add(0x40); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis,
        },
    )?)
}

pub(super) fn unit(name: &str) -> LifecycleUnitName {
    build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some(name.to_owned()),
    })
}

pub(super) fn lock_plan(op: LifecyclePrimaryMutationOperation) -> LifecycleStagePlanParams {
    build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: op,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: false,
        }),
        ..Default::default()
    })
}

pub(super) fn service_cmd(
    op: LifecycleOperationKind,
    unit_name: LifecycleUnitName,
    enable_on_boot: bool,
    fencing_token: FencingToken,
) -> LifecycleCommandProduct {
    build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
        view: Some(LifecycleCommandView::DaemonService(
            build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
                operation: Some(op),
                service_unit_id: Some(unit_name),
                enable_on_boot: Some(enable_on_boot),
                fencing_token: Some(fencing_token),
                ..Default::default()
            }),
        )),
        ..Default::default()
    })
}

pub(super) fn lock_cmd(
    op: LifecycleOperationKind,
    unit_name: LifecycleUnitName,
    lease_ttl_millis: u64,
    fencing_token: FencingToken,
) -> LifecycleCommandProduct {
    build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
        view: Some(LifecycleCommandView::SingleInstanceLock(
            build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
                operation: Some(op),
                service_unit_id: Some(unit_name),
                lease_ttl_millis: Some(lease_ttl_millis),
                fencing_token: Some(fencing_token),
                ..Default::default()
            }),
        )),
        ..Default::default()
    })
}

pub(super) fn expected_pre_custody_member_err(
    disposition: LifecyclePreCustodyDisposition,
    member_error: LifecycleSubstituteMemberError,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyMemberSource {
            disposition,
            member_source: Box::new(member_error),
            unconsumed_authorization,
        },
    })
}

pub(super) fn expected_post_custody_member_err(
    disposition: LifecyclePostCustodyDisposition,
    member_error: LifecycleSubstituteMemberError,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PostCustodyMemberSource {
            disposition,
            member_source: Box::new(member_error),
        },
    })
}

pub(super) fn expected_pre_custody_refusal_err(
    detail: LifecycleVerifiedPreCustodyRefusalDetail,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail,
            unconsumed_authorization,
        },
    })
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-INVOKE-STORE-REPLAY-OR-CUSTODY-REFUSAL, BRANCH-INVOKE-POST-CUSTODY-CRASH-BEFORE-EFFECT
/// Contract: invoke replays settled OutputProducts idempotently, maps KeyPayloadMismatch, LiveLeaseConflict, store offline errors (preserving Fresh auth), MissingStagedCommandForResume, and PostCustodyCrashBeforeEffect.
/// Arrange: Healthy substitute with backing store; run AcquireLock once, replay identical Fresh and ResumeByKey, send different payload on same key, simulate PostCustodyCrashBeforeEffect + concurrent LiveLeaseConflict, take store offline, and clear staged command before ResumeByKey.
/// Act: invoke each scenario via ILifecyclePort::invoke.
/// Assert: exact outcomes, whole LifecycleError equality, downcast member errors (including inner IdempotencyStoreError and opaque store member source), and value-extracted single-use constant-time equality hold across every branch.
#[test]
fn invoke_handles_store_replay_custody_refusals_and_post_custody_crash()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());
    let plan = lock_plan(LifecyclePrimaryMutationOperation::AcquireLock);
    let key_replay = unique_key(0x01, ExecutionIdempotencyScopeKind::StageExecution)?;
    let cmd_a = lock_cmd(
        LifecycleOperationKind::AcquireLock,
        unit("replay.lock"),
        5_000,
        FencingToken::initial(),
    );
    let cmd_b = lock_cmd(
        LifecycleOperationKind::AcquireLock,
        unit("different.lock"),
        5_000,
        FencingToken::initial(),
    );

    // Act — initial acquire + identical Fresh replay + ResumeByKey replay + KeyPayloadMismatch
    let first = poll_ready(sub.invoke(
        LifecyclePortParams { plan_params: plan },
        LifecyclePayload {
            idempotency_key: key_replay,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: cmd_a.clone(),
                authorization: None,
            }),
        },
    ))??;
    let replayed_fresh = poll_ready(sub.invoke(
        LifecyclePortParams { plan_params: plan },
        LifecyclePayload {
            idempotency_key: key_replay,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: cmd_a,
                authorization: None,
            }),
        },
    ))??;
    let replayed_resume = poll_ready(sub.invoke(
        LifecyclePortParams { plan_params: plan },
        LifecyclePayload {
            idempotency_key: key_replay,
            envelope: LifecycleInvocationEnvelope::ResumeByKey,
        },
    ))??;
    let err_mismatch = poll_ready(sub.invoke(
        LifecyclePortParams { plan_params: plan },
        LifecyclePayload {
            idempotency_key: key_replay,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: cmd_b,
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("different payload on same key fails")?;

    // Act — PostCustodyCrashBeforeEffect + LiveLeaseConflict + MissingStagedCommandForResume
    let key_crash = unique_key(0x02, ExecutionIdempotencyScopeKind::StageExecution)?;
    let install_plan = build_lifecycle_stage_plan_params(Default::default());
    let _ = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::PostCustodyCrashBeforeEffect,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let err_crash = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: install_plan,
        },
        LifecyclePayload {
            idempotency_key: key_crash,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: build_lifecycle_command_product(Default::default()),
                authorization: Some(build_single_use_lifecycle_authorization_product(
                    Default::default(),
                )),
            }),
        },
    ))?
    .err()
    .ok_or("crash before effect returns AmbiguousInFlightFailure")?;
    let _ = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::Healthy,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let err_live_lease = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: install_plan,
        },
        LifecyclePayload {
            idempotency_key: key_crash,
            envelope: LifecycleInvocationEnvelope::ResumeByKey,
        },
    ))?
    .err()
    .ok_or("live lease conflict")?;

    let _ = sub.advance_virtual_clock(
        AdvanceLifecycleSubstituteClockParams {
            delta_millis: 6_000,
        },
        AdvanceLifecycleSubstituteClockPayload,
    )?;
    {
        let mut guard = sub
            .shared_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.staged_commands.clear();
    }
    let err_missing_staged = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: install_plan,
        },
        LifecyclePayload {
            idempotency_key: key_crash,
            envelope: LifecycleInvocationEnvelope::ResumeByKey,
        },
    ))?
    .err()
    .ok_or("missing staged command refused")?;

    let _ = sub
        .store_clock_substitute
        .as_ref()
        .ok_or("linked store")?
        .transition_service_state(
            TransitionSubstituteStateParams {
                target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
            },
            TransitionSubstituteStatePayload,
        );
    let err_store_offline = poll_ready(sub.invoke(
        LifecyclePortParams {
            plan_params: install_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x03, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: build_lifecycle_command_product(Default::default()),
                authorization: Some(build_single_use_lifecycle_authorization_product(
                    Default::default(),
                )),
            }),
        },
    ))?
    .err()
    .ok_or("offline store fails")?;

    // Assert
    assert_eq!(first, replayed_fresh);
    assert_eq!(first, replayed_resume);
    assert_eq!(
        err_mismatch,
        expected_pre_custody_refusal_err(
            LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
            None,
        )
    );
    assert_eq!(err_mismatch.into_unconsumed_authorization(), None);

    assert_eq!(
        err_crash,
        expected_post_custody_member_err(
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            LifecycleSubstituteMemberError::InFlightInterruptedBeforeEffect {
                operation: LifecycleOperationKind::InstallService,
            },
        )
    );
    assert_eq!(
        err_crash.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::InFlightInterruptedBeforeEffect {
                operation: LifecycleOperationKind::InstallService,
            }
        )
    );
    assert_eq!(err_crash.into_unconsumed_authorization(), None);

    assert_eq!(
        err_live_lease,
        expected_pre_custody_refusal_err(
            LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
            None,
        )
    );
    assert_eq!(err_live_lease.into_unconsumed_authorization(), None);

    assert_eq!(
        err_missing_staged,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::MissingStagedCommandForResume {
                operation: LifecycleOperationKind::InstallService,
            },
            None,
        )
    );
    assert_eq!(
        err_missing_staged.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::MissingStagedCommandForResume {
                operation: LifecycleOperationKind::InstallService,
            }
        )
    );
    assert_eq!(err_missing_staged.into_unconsumed_authorization(), None);

    let expected_inner_store_err = || {
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(
                IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        })
    };
    assert_eq!(
        err_store_offline,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::PreEffectFailure,
            LifecycleSubstituteMemberError::IdempotencyStore(Box::new(expected_inner_store_err())),
            Some(build_single_use_lifecycle_authorization_product(
                Default::default()
            )),
        )
    );
    let member_src = err_store_offline
        .downcast_member_source::<LifecycleSubstituteMemberError>()
        .ok_or("member source downcasts to LifecycleSubstituteMemberError")?;
    assert_eq!(
        member_src,
        &LifecycleSubstituteMemberError::IdempotencyStore(Box::new(expected_inner_store_err()))
    );
    if let LifecycleSubstituteMemberError::IdempotencyStore(inner_store_err) = member_src {
        assert_eq!(
            inner_store_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
            Some(
                &IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                }
            )
        );
    }
    assert_eq!(
        err_store_offline.into_unconsumed_authorization(),
        Some(build_single_use_lifecycle_authorization_product(
            Default::default()
        ))
    );
    Ok(())
} // invoke_handles_store_replay_custody_refusals_and_post_custody_crash
