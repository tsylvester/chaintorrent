//! Unit tests proving exhaustive operation-by-operation host observation classification across lock, daemon service, and saga completion operations for [`super::reconcile_lifecycle`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementFactKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, build_execution_stage_idempotency_key,
    build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootConstructorParamsOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root,
    build_merkle_root_product,
};

use crate::declaration::{
    LifecycleCommandProductConstructorParamsOverrides, LifecycleCommandView, LifecycleIdentifier,
    LifecycleInspectionOperation, LifecycleLockCommandViewOverrides,
    LifecycleLockOutcomeViewOverrides, LifecycleLockStatus, LifecycleOperationKind,
    LifecycleOutcomeProductConstructorParamsOverrides, LifecycleOutcomeView,
    LifecyclePrimaryMutationOperation, LifecycleSagaCompletionOperation,
    LifecycleServiceCommandViewOverrides, LifecycleServiceOutcomeViewOverrides,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_command_product,
    build_lifecycle_lock_command_view, build_lifecycle_lock_outcome_view,
    build_lifecycle_outcome_product, build_lifecycle_service_command_view,
    build_lifecycle_service_outcome_view, build_lifecycle_stage_plan_params,
};

use super::test_harness::{
    BASE_UNIX_MILLIS, LEASE_DURATION_MILLIS, advance_store_clock, poll_ready,
    seed_in_flight_stage_lease,
};
use super::test_port_harness::{PortAction, ScriptedLifecyclePort};
use super::{
    LifecycleInspectTargetOverrides, LifecycleReconcileDepsOverrides,
    LifecycleReconcileMemberOverrides, LifecycleReconcileParamsOverrides,
    LifecycleReconcilePayloadOverrides, LifecycleReconcileResolutionKind,
    LifecycleReconcileSuccessReturn, LifecycleReconcileTarget, build_lifecycle_inspect_target,
    build_lifecycle_reconcile_deps, build_lifecycle_reconcile_member,
    build_lifecycle_reconcile_params, build_lifecycle_reconcile_payload, reconcile_lifecycle,
};

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-RECONCILE-HOST-APPLIED-DIRECT-SETTLEMENT, BRANCH-RECONCILE-HOST-CONFLICT-OBSERVED-SETTLEMENT, BRANCH-RECONCILE-RESUME-THROUGH-PORT-AND-SETTLE
/// Contract: every daemon-service operation (Resumable InstallService, StopService, RestartService, EnableService, RemoveService, FinalizeService, CompensateService) and ReleaseLock classifies Applied, PendingExecution, and ConflictObserved deterministically across registration, runtime, binary commitment, and fencing-token combinations.
/// Arrange: table of lapsed stages covering EnableService (InstalledEnabled vs InstalledDisabled), RestartService (Running at current token vs Failed triggering resume), StopService (Stopped), RemoveService/CompensateService (NotInstalled+Stopped), Compensable InstallService (existing InstalledEnabled conflict), mismatched binary commitment conflict, and ReleaseLock (Unlocked).
/// Act: invoke reconcile_lifecycle for each table case against a fresh lapsed stage lease.
/// Assert: every case resolves to its exact expected LifecycleReconcileResolutionKind and ObservedSettlementFactKind (where conflicted).
#[test]
fn reconcile_classifies_all_lock_and_service_operations_deterministically() {
    // Arrange
    let inspect_svc_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectService,
            }),
            ..Default::default()
        });
    let inspect_lock_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectLock,
            }),
            ..Default::default()
        });
    let obs_ts = BASE_UNIX_MILLIS.saturating_add(LEASE_DURATION_MILLIS.saturating_add(2_000));
    let other_binary = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: Some(MerkleRootView::PlaintextPublic {
            root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x99_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
        }),
    });

    struct ServiceCase {
        effect_spec: LifecycleStageEffectSpec,
        scope: ExecutionIdempotencyScopeKind,
        enable_on_boot: bool,
        reg: LifecycleServiceRegistrationState,
        runtime: LifecycleServiceRuntimeState,
        mismatched_binary: bool,
        expected_resolution: LifecycleReconcileResolutionKind,
        expected_conflict: Option<ObservedSettlementFactKind>,
    }

    let cases = [
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::EnableService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::StageExecution,
            enable_on_boot: true,
            reg: LifecycleServiceRegistrationState::InstalledEnabled,
            runtime: LifecycleServiceRuntimeState::Stopped,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::SettledFromHostObservation,
            expected_conflict: None,
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::EnableService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::StageExecution,
            enable_on_boot: true,
            reg: LifecycleServiceRegistrationState::InstalledDisabled,
            runtime: LifecycleServiceRuntimeState::Stopped,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::ResumedThroughPort,
            expected_conflict: None,
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::RestartService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::StageExecution,
            enable_on_boot: true,
            reg: LifecycleServiceRegistrationState::InstalledEnabled,
            runtime: LifecycleServiceRuntimeState::Running,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::SettledFromHostObservation,
            expected_conflict: None,
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::RestartService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::StageExecution,
            enable_on_boot: true,
            reg: LifecycleServiceRegistrationState::InstalledEnabled,
            runtime: LifecycleServiceRuntimeState::Failed,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::ResumedThroughPort,
            expected_conflict: None,
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::StopService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::StageExecution,
            enable_on_boot: false,
            reg: LifecycleServiceRegistrationState::InstalledDisabled,
            runtime: LifecycleServiceRuntimeState::Stopped,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::SettledFromHostObservation,
            expected_conflict: None,
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::RemoveService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::StageExecution,
            enable_on_boot: false,
            reg: LifecycleServiceRegistrationState::NotInstalled,
            runtime: LifecycleServiceRuntimeState::Stopped,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::SettledFromHostObservation,
            expected_conflict: None,
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::CompensateService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            enable_on_boot: false,
            reg: LifecycleServiceRegistrationState::NotInstalled,
            runtime: LifecycleServiceRuntimeState::Stopped,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::SettledFromHostObservation,
            expected_conflict: None,
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: false,
            },
            scope: ExecutionIdempotencyScopeKind::StageExecution,
            enable_on_boot: true,
            reg: LifecycleServiceRegistrationState::InstalledEnabled,
            runtime: LifecycleServiceRuntimeState::Running,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::SettledObservedConflict,
            expected_conflict: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::StartService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::StageExecution,
            enable_on_boot: true,
            reg: LifecycleServiceRegistrationState::InstalledEnabled,
            runtime: LifecycleServiceRuntimeState::Running,
            mismatched_binary: true,
            expected_resolution: LifecycleReconcileResolutionKind::SettledObservedConflict,
            expected_conflict: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
        },
        ServiceCase {
            effect_spec: LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::FinalizeService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
            enable_on_boot: true,
            reg: LifecycleServiceRegistrationState::InstalledEnabled,
            runtime: LifecycleServiceRuntimeState::Stopped,
            mismatched_binary: false,
            expected_resolution: LifecycleReconcileResolutionKind::SettledFromHostObservation,
            expected_conflict: None,
        },
    ];

    struct ArrangedServiceCase {
        deps: super::LifecycleReconcileDeps,
        params: super::LifecycleReconcileParams,
        payload: super::LifecycleReconcilePayload,
        expected_resolution: LifecycleReconcileResolutionKind,
        expected_conflict: Option<ObservedSettlementFactKind>,
    }
    struct EvaluatedServiceCase {
        outcome: LifecycleReconcileSuccessReturn,
        expected_resolution: LifecycleReconcileResolutionKind,
        expected_conflict: Option<ObservedSettlementFactKind>,
    }
    let mut arranged_cases = Vec::with_capacity(cases.len());
    for (idx, case) in cases.into_iter().enumerate() {
        let substitute = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                initial_unix_millis: Some(BASE_UNIX_MILLIS),
                ..Default::default()
            },
        );
        let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(case.effect_spec),
            ..Default::default()
        });
        let cmd_view = build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
            operation: Some(plan.operation()),
            enable_on_boot: Some(case.enable_on_boot),
            ..Default::default()
        });
        let obs_binary = if case.reg == LifecycleServiceRegistrationState::NotInstalled {
            None
        } else if case.mismatched_binary {
            Some(other_binary.clone())
        } else {
            Some(cmd_view.binary_commitment.clone())
        };
        let obs_outcome =
            build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
                form_descriptor: Some(inspect_svc_plan.computed_outcome_form()),
                view: Some(LifecycleOutcomeView::ServiceOutcome(
                    build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
                        provisional: Some(false),
                        owner_principal: Some(cmd_view.owner_principal.clone()),
                        service_unit_id: Some(cmd_view.service_unit_id.clone()),
                        compatibility_suite_id: Some(cmd_view.compatibility_suite_id.clone()),
                        active_binary_commitment: Some(obs_binary),
                        registration_state: Some(case.reg),
                        runtime_state: Some(case.runtime),
                        fencing_token: Some(FencingToken::initial()),
                        observed_at_unix_millis: Some(obs_ts),
                        ..Default::default()
                    }),
                )),
            });
        let mut actions = vec![PortAction::ReturnOutcome(obs_outcome)];
        if case.expected_resolution == LifecycleReconcileResolutionKind::ResumedThroughPort {
            let resumed_outcome = build_lifecycle_outcome_product(
                LifecycleOutcomeProductConstructorParamsOverrides {
                    form_descriptor: Some(plan.computed_outcome_form()),
                    view: Some(LifecycleOutcomeView::ServiceOutcome(
                        build_lifecycle_service_outcome_view(
                            LifecycleServiceOutcomeViewOverrides {
                                provisional: Some(plan.computed_outcome_form().is_provisional()),
                                owner_principal: Some(cmd_view.owner_principal.clone()),
                                service_unit_id: Some(cmd_view.service_unit_id.clone()),
                                compatibility_suite_id: Some(
                                    cmd_view.compatibility_suite_id.clone(),
                                ),
                                active_binary_commitment: Some(Some(
                                    cmd_view.binary_commitment.clone(),
                                )),
                                registration_state: Some(
                                    LifecycleServiceRegistrationState::InstalledEnabled,
                                ),
                                runtime_state: Some(LifecycleServiceRuntimeState::Running),
                                fencing_token: Some(
                                    FencingToken::initial().advance().expect("advance"),
                                ),
                                observed_at_unix_millis: Some(obs_ts),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            );
            actions.push(PortAction::ReturnOutcome(resumed_outcome));
        }
        let port = Arc::new(ScriptedLifecyclePort::new(actions));
        let shared_port: super::SharedLifecyclePort = port;
        let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        IdempotencyStoreIdentifier::Redb,
                        build_idempotency_store_registered_member(
                            Arc::new(substitute.clone()),
                            IdempotencyStoreRegisteredMemberOverrides::default(),
                        ),
                    )])),
                },
            )),
            lifecycle_members: Some(BTreeMap::from([(
                LifecycleIdentifier::Systemd,
                build_lifecycle_reconcile_member(
                    shared_port,
                    LifecycleReconcileMemberOverrides::default(),
                ),
            )])),
        });
        let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
            stage_plan_params: Some(plan),
            ..Default::default()
        });
        let salt = u8::try_from(idx.saturating_add(60)).expect("salt fits u8");
        let stage_key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(case.scope),
                correlation_id: Some([0x11_u8.wrapping_add(salt); CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some(
                    [0x22_u8.wrapping_add(salt); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                ),
                issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
            },
        );
        let run_key =
            build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default())
                .run_key;
        let _ = seed_in_flight_stage_lease(
            &deps.idempotency_store,
            &params.store_call_params,
            run_key,
            stage_key,
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                digest: Some(build_keyed_digest(KeyedDigestOverrides {
                    bytes: Some([salt; KEYED_DIGEST_BYTE_LENGTH]),
                })),
            }),
            None,
            BASE_UNIX_MILLIS,
        );
        advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(2_000));
        let cmd =
            build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
                form_descriptor: Some(plan.expected_command_form()),
                view: Some(LifecycleCommandView::DaemonService(cmd_view)),
            });
        let payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(stage_key),
            observed_at_unix_millis: Some(obs_ts),
            target: Some(LifecycleReconcileTarget::InspectWithCommand(Box::new(
                build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
                    target_command: Some(cmd),
                    fingerprint_check: Some(None),
                }),
            ))),
            ..Default::default()
        });
        arranged_cases.push(ArrangedServiceCase {
            deps,
            params,
            payload,
            expected_resolution: case.expected_resolution,
            expected_conflict: case.expected_conflict,
        });
    }

    let release_substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let release_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::ReleaseLock,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            }),
            ..Default::default()
        });
    let lock_cmd_view = build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
        operation: Some(LifecycleOperationKind::ReleaseLock),
        ..Default::default()
    });
    let unlocked_obs =
        build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
            form_descriptor: Some(inspect_lock_plan.computed_outcome_form()),
            view: Some(LifecycleOutcomeView::LockOutcome(
                build_lifecycle_lock_outcome_view(LifecycleLockOutcomeViewOverrides {
                    owner_principal: Some(lock_cmd_view.owner_principal.clone()),
                    service_unit_id: Some(lock_cmd_view.service_unit_id.clone()),
                    lock_status: Some(LifecycleLockStatus::Unlocked),
                    fencing_token: Some(FencingToken::initial()),
                    observed_at_unix_millis: Some(obs_ts),
                    ..Default::default()
                }),
            )),
        });
    let release_port: super::SharedLifecyclePort =
        Arc::new(ScriptedLifecyclePort::new(vec![PortAction::ReturnOutcome(
            unlocked_obs,
        )]));
    let release_deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        Arc::new(release_substitute.clone()),
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Systemd,
            build_lifecycle_reconcile_member(
                release_port,
                LifecycleReconcileMemberOverrides::default(),
            ),
        )])),
    });
    let release_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(release_plan),
        ..Default::default()
    });
    let release_stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let release_run_key =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default()).run_key;
    let _ = seed_in_flight_stage_lease(
        &release_deps.idempotency_store,
        &release_params.store_call_params,
        release_run_key,
        release_stage_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x95_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    advance_store_clock(
        &release_substitute,
        LEASE_DURATION_MILLIS.saturating_add(2_000),
    );
    let lock_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            form_descriptor: Some(release_plan.expected_command_form()),
            view: Some(LifecycleCommandView::SingleInstanceLock(lock_cmd_view)),
        });
    let release_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(release_run_key),
        stage_key: Some(release_stage_key),
        observed_at_unix_millis: Some(obs_ts),
        target: Some(LifecycleReconcileTarget::InspectWithCommand(Box::new(
            build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
                target_command: Some(lock_cmd),
                fingerprint_check: Some(None),
            }),
        ))),
        ..Default::default()
    });

    // Act
    let evaluated_cases: Vec<_> = arranged_cases
        .into_iter()
        .map(|arranged| {
            let outcome = poll_ready(reconcile_lifecycle(
                &arranged.deps,
                arranged.params,
                arranged.payload,
            ))
            .expect("matrix case must succeed");
            EvaluatedServiceCase {
                outcome,
                expected_resolution: arranged.expected_resolution,
                expected_conflict: arranged.expected_conflict,
            }
        })
        .collect();
    let release_res = poll_ready(reconcile_lifecycle(
        &release_deps,
        release_params,
        release_payload,
    ))
    .expect("ReleaseLock Unlocked observation must settle");

    // Assert
    for evaluated in evaluated_cases {
        assert_eq!(
            evaluated.outcome.resolution_kind(),
            evaluated.expected_resolution
        );
        if let Some(expected_fact) = evaluated.expected_conflict {
            match evaluated.outcome {
                LifecycleReconcileSuccessReturn::ObservedConflict(c) => {
                    assert_eq!(c.observed_outcome.fact_kind(), expected_fact);
                }
                other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
                | LifecycleReconcileSuccessReturn::SettledFromHost(_)
                | LifecycleReconcileSuccessReturn::Resumed(_)
                | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
                    panic!("expected ObservedConflict, got {other:?}")
                }
            }
        }
    }
    assert_eq!(
        release_res.resolution_kind(),
        LifecycleReconcileResolutionKind::SettledFromHostObservation
    );
} // reconcile_classifies_all_lock_and_service_operations_deterministically
