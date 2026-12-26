//! Unit tests covering pre-effect host conflicts, observed-settlement commitment, single-use authorization recovery, and `ReplayedFailure` replay on `ILifecyclePort::invoke` for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, FencingTokenConstructorParams,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    LifecycleAuthorizationKind, LifecycleAuthorizationViewOverrides, LifecycleEncodingVersion,
    LifecycleFamilyInput, LifecycleHostPlatform, LifecycleInvocationEnvelope, LifecycleLockScope,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
    LifecycleSagaCompletionOperation, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleSlotRelation, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanVerifiedParamsOverrides, LifecycleTargetKind,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides, build_lifecycle_authorization_view,
    build_lifecycle_stage_plan_params, build_single_use_lifecycle_authorization_product,
};
use crate::error::{
    LifecycleDisposition, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition,
};
use crate::port::{ILifecyclePort, LifecyclePayload, LifecyclePortParams};
use crate::reconcile::OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH;

use super::test::poll_ready;
use super::test_invoke_faults_and_custody::{
    expected_pre_custody_member_err, lock_cmd, lock_plan, service_cmd, unique_key, unit,
};
use crate::port_substitute::{
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, LifecycleHostUnitKey,
    LifecycleSimulatedServiceEntryOverrides, LifecycleSubstituteMemberError,
    LifecycleSubstituteState, SeedLifecycleServiceStateParams, SeedLifecycleServiceStatePayload,
    SpawnLifecyclePeerInstanceParams, SpawnLifecyclePeerInstancePayload,
    TransitionLifecycleSubstituteStateParams, TransitionLifecycleSubstituteStatePayload,
    build_lifecycle_port_substitute, build_lifecycle_simulated_service_entry,
};

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-INVOKE-HOST-CONFLICT-OBSERVED-SETTLEMENT
/// Contract: host conflicts (competing live lock, wedged Failed runtime, strict missing unit, strict finalize on NotInstalled, strict committed-unit conflict, and superseded fencing token) settle ObservedServiceSettlement without mutating host state, return unconsumed Fresh authorization, and replay as ReplayedFailure with zero wrapper.
/// Arrange: primary and peer substitute handles, seeded services, and StrictInstalledUnitPrerequisite state.
/// Act: trigger each conflict path and replay the strict-missing-unit key via ResumeByKey.
/// Assert: each conflict matches whole LifecycleError, exact LifecycleSubstituteMemberError, and value-extracted constant-time equality on Fresh authorization; ResumeByKey returns exact whole ReplayedFailure with ObservedServiceSettlement and None authorization.
#[test]
fn invoke_host_conflicts_settle_observed_outcomes_and_replay_failures() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let primary = build_lifecycle_port_substitute(Default::default());
    let peer = primary.spawn_peer_instance(
        SpawnLifecyclePeerInstanceParams,
        SpawnLifecyclePeerInstancePayload,
    )?;
    let lock_acquire_plan = lock_plan(LifecyclePrimaryMutationOperation::AcquireLock);
    let contended_unit = unit("contended.lock");
    let _ = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: lock_acquire_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x10, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: lock_cmd(
                    LifecycleOperationKind::AcquireLock,
                    contended_unit.clone(),
                    5_000,
                    FencingToken::initial(),
                ),
                authorization: None,
            }),
        },
    ))??;

    // Act — peer lock contention
    let err_lock_contend = poll_ready(peer.invoke(
        LifecyclePortParams {
            plan_params: lock_acquire_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x11, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: lock_cmd(
                    LifecycleOperationKind::AcquireLock,
                    contended_unit,
                    5_000,
                    FencingToken::initial(),
                ),
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("peer lock contention must fail")?;

    // Act — strict prerequisite StartService on NotInstalled with authorization -> NoEffectObserved + ReplayedFailure
    let _ = primary.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::StrictInstalledUnitPrerequisite,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let missing_unit = unit("missing.svc");
    let start_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            authorization: LifecycleStageAuthorizationSpec::Required {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
            },
            crash_repetition_admitted: false,
        }),
        ..Default::default()
    });
    let key_missing = unique_key(0x12, ExecutionIdempotencyScopeKind::StageExecution)?;
    let build_start_auth = || {
        build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        service_unit_id: Some(missing_unit.clone()),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )
    };
    let err_not_installed = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: start_plan,
        },
        LifecyclePayload {
            idempotency_key: key_missing,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::StartService,
                    missing_unit.clone(),
                    true,
                    FencingToken::initial(),
                ),
                authorization: Some(build_start_auth()),
            }),
        },
    ))?
    .err()
    .ok_or("strict StartService on NotInstalled refuses")?;
    let err_replayed = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: start_plan,
        },
        LifecyclePayload {
            idempotency_key: key_missing,
            envelope: LifecycleInvocationEnvelope::ResumeByKey,
        },
    ))?
    .err()
    .ok_or("replayed failure on same key")?;

    // Act — FinalizeService on NotInstalled -> RevertedOnServiceState
    let finalize_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::FinalizeService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let err_finalize_missing = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: finalize_plan,
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x13, ExecutionIdempotencyScopeKind::SagaFinalizer)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::FinalizeService,
                    missing_unit.clone(),
                    true,
                    FencingToken::initial(),
                ),
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("strict FinalizeService on NotInstalled refuses")?;

    // Act — Superseded fencing token + ExistingCommittedServiceConflict + Wedged Failed runtime
    let seeded_unit = unit("seeded.svc");
    let seeded_key = LifecycleHostUnitKey {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        service_unit_id: seeded_unit.clone(),
    };
    let token5 = FencingToken::try_new(FencingTokenConstructorParams { sequence: 5 })?;
    let _ = primary.seed_host_service_state(
        SeedLifecycleServiceStateParams {
            unit_key: seeded_key.clone(),
        },
        SeedLifecycleServiceStatePayload {
            entry: Some(build_lifecycle_simulated_service_entry(
                LifecycleSimulatedServiceEntryOverrides {
                    observed_fencing_token: Some(token5),
                    runtime_state: Some(LifecycleServiceRuntimeState::Stopped),
                    ..Default::default()
                },
            )),
        },
    )?;
    let err_superseded = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: build_lifecycle_stage_plan_params(
                LifecycleStagePlanVerifiedParamsOverrides {
                    effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                        operation: LifecyclePrimaryMutationOperation::StartService,
                        authorization: LifecycleStageAuthorizationSpec::Absent,
                        crash_repetition_admitted: false,
                    }),
                    ..Default::default()
                },
            ),
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x14, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::StartService,
                    seeded_unit.clone(),
                    true,
                    FencingToken::initial(),
                ),
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("superseded token refused")?;

    let err_committed_conflict = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: build_lifecycle_stage_plan_params(
                LifecycleStagePlanVerifiedParamsOverrides {
                    effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                        operation: LifecyclePrimaryMutationOperation::InstallService,
                        authorization: LifecycleStageAuthorizationSpec::Absent,
                        crash_repetition_admitted: false,
                    }),
                    ..Default::default()
                },
            ),
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x15, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::InstallService,
                    seeded_unit.clone(),
                    true,
                    token5,
                ),
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("existing committed service conflict")?;

    let _ = primary.seed_host_service_state(
        SeedLifecycleServiceStateParams {
            unit_key: seeded_key,
        },
        SeedLifecycleServiceStatePayload {
            entry: Some(build_lifecycle_simulated_service_entry(
                LifecycleSimulatedServiceEntryOverrides {
                    observed_fencing_token: Some(token5),
                    runtime_state: Some(LifecycleServiceRuntimeState::Failed),
                    ..Default::default()
                },
            )),
        },
    )?;
    let err_unresolvable = poll_ready(primary.invoke(
        LifecyclePortParams {
            plan_params: build_lifecycle_stage_plan_params(
                LifecycleStagePlanVerifiedParamsOverrides {
                    effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                        operation: LifecyclePrimaryMutationOperation::StartService,
                        authorization: LifecycleStageAuthorizationSpec::Absent,
                        crash_repetition_admitted: false,
                    }),
                    ..Default::default()
                },
            ),
        },
        LifecyclePayload {
            idempotency_key: unique_key(0x16, ExecutionIdempotencyScopeKind::StageExecution)?,
            envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                command: service_cmd(
                    LifecycleOperationKind::StartService,
                    seeded_unit,
                    true,
                    token5,
                ),
                authorization: None,
            }),
        },
    ))?
    .err()
    .ok_or("failed runtime state blocks StartService")?;

    // Assert
    assert_eq!(
        err_lock_contend,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::SingleInstanceLockContention {
                unit_name: unit("contended.lock"),
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            },
            None,
        )
    );
    assert_eq!(
        err_lock_contend.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::SingleInstanceLockContention {
                unit_name: unit("contended.lock"),
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            }
        )
    );
    assert_eq!(err_lock_contend.into_unconsumed_authorization(), None);

    assert_eq!(
        err_not_installed,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::ServiceUnitNotInstalled {
                operation: LifecycleOperationKind::StartService,
                unit_name: unit("missing.svc"),
            },
            Some(build_start_auth()),
        )
    );
    assert_eq!(
        err_not_installed.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(&LifecycleSubstituteMemberError::ServiceUnitNotInstalled {
            operation: LifecycleOperationKind::StartService,
            unit_name: unit("missing.svc"),
        })
    );
    assert_eq!(
        err_not_installed.into_unconsumed_authorization(),
        Some(build_start_auth())
    );

    let mut expected_fact_bytes = Vec::with_capacity(OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH);
    expected_fact_bytes.push(LifecycleEncodingVersion::V1.wire_code());
    expected_fact_bytes.push(LifecycleOperationKind::StartService.wire_code());
    expected_fact_bytes.push(LifecycleTargetKind::DaemonService.wire_code());
    expected_fact_bytes.push(LifecycleServiceRegistrationState::NotInstalled.wire_code());
    expected_fact_bytes.push(LifecycleServiceRuntimeState::Stopped.wire_code());
    expected_fact_bytes.extend_from_slice(&FencingToken::initial().sequence().to_be_bytes());
    let expected_observed =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
            observed_fact_bytes: expected_fact_bytes,
        })?;
    let expected_replayed_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
            observation: expected_observed,
        })?;
    assert_eq!(
        err_replayed,
        LifecycleError::new(LifecycleErrorVerifiedParams {
            spec: LifecycleErrorSpec::ReplayedFailure {
                disposition: LifecycleDisposition::ValueRefusal,
                outcome: expected_replayed_outcome,
            },
        })
    );
    assert_eq!(err_replayed.into_unconsumed_authorization(), None);

    assert_eq!(
        err_finalize_missing,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::ServiceUnitNotInstalled {
                operation: LifecycleOperationKind::FinalizeService,
                unit_name: unit("missing.svc"),
            },
            None,
        )
    );
    assert_eq!(
        err_finalize_missing.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(&LifecycleSubstituteMemberError::ServiceUnitNotInstalled {
            operation: LifecycleOperationKind::FinalizeService,
            unit_name: unit("missing.svc"),
        })
    );
    assert_eq!(err_finalize_missing.into_unconsumed_authorization(), None);

    assert_eq!(
        err_superseded,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::SupersededCommandFencingToken {
                unit_name: unit("seeded.svc"),
                presented_token: FencingToken::initial(),
                observed_token: token5,
            },
            None,
        )
    );
    assert_eq!(
        err_superseded.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::SupersededCommandFencingToken {
                unit_name: unit("seeded.svc"),
                presented_token: FencingToken::initial(),
                observed_token: token5,
            }
        )
    );
    assert_eq!(err_superseded.into_unconsumed_authorization(), None);

    assert_eq!(
        err_committed_conflict,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::ExistingCommittedServiceConflict {
                unit_name: unit("seeded.svc"),
                registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
            },
            None,
        )
    );
    assert_eq!(
        err_committed_conflict.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::ExistingCommittedServiceConflict {
                unit_name: unit("seeded.svc"),
                registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
            }
        )
    );
    assert_eq!(err_committed_conflict.into_unconsumed_authorization(), None);

    assert_eq!(
        err_unresolvable,
        expected_pre_custody_member_err(
            LifecyclePreCustodyDisposition::ValueRefusal,
            LifecycleSubstituteMemberError::ServiceUnitUnresolvableRuntimeState {
                operation: LifecycleOperationKind::StartService,
                unit_name: unit("seeded.svc"),
                runtime_state: LifecycleServiceRuntimeState::Failed,
            },
            None,
        )
    );
    assert_eq!(
        err_unresolvable.downcast_member_source::<LifecycleSubstituteMemberError>(),
        Some(
            &LifecycleSubstituteMemberError::ServiceUnitUnresolvableRuntimeState {
                operation: LifecycleOperationKind::StartService,
                unit_name: unit("seeded.svc"),
                runtime_state: LifecycleServiceRuntimeState::Failed,
            }
        )
    );
    assert_eq!(err_unresolvable.into_unconsumed_authorization(), None);
    Ok(())
} // invoke_host_conflicts_settle_observed_outcomes_and_replay_failures
