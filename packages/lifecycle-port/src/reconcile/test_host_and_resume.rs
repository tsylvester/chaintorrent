//! Unit tests covering host unresolvable escalation and applied direct settlement for [`super::reconcile_lifecycle`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    InputFingerprintConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, SingleUseCustodySlotConstructorParamsOverrides,
    SingleUseCustodySlotForm, SingleUseCustodyValue, build_single_use_custody_slot,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    LifecycleAuthorizationKind, LifecycleAuthorizationSlotForm,
    LifecycleCommandProductConstructorParamsOverrides, LifecycleCommandView, LifecycleIdentifier,
    LifecycleInspectionOperation, LifecycleLockCommandViewOverrides,
    LifecycleLockOutcomeViewOverrides, LifecycleLockStatus, LifecycleOperationKind,
    LifecycleOutcomeProductConstructorParamsOverrides, LifecycleOutcomeView,
    LifecyclePrimaryMutationOperation, LifecycleServiceCommandViewOverrides,
    LifecycleServiceOutcomeViewOverrides, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleSlotRelation, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanVerifiedParamsOverrides,
    build_lifecycle_command_product, build_lifecycle_lock_command_view,
    build_lifecycle_lock_outcome_view, build_lifecycle_outcome_product,
    build_lifecycle_service_command_view, build_lifecycle_service_outcome_view,
    build_lifecycle_stage_plan_params,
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
    LifecycleReconcileSuccessReturn, LifecycleReconcileTarget, LifecycleUnresolvableReason,
    build_lifecycle_inspect_target, build_lifecycle_reconcile_deps,
    build_lifecycle_reconcile_member, build_lifecycle_reconcile_params,
    build_lifecycle_reconcile_payload, reconcile_lifecycle,
};

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-RECONCILE-HOST-UNRESOLVABLE-ESCALATION
/// Contract: Failed runtime state on non-cleanup/non-restart operations and transitional Starting/Stopping states classify as UnresolvableState and return EscalationRequired without mutating the store.
/// Arrange: lapsed StartService stage lease inspected as Failed, Starting, and Stopping.
/// Act: invoke reconcile_lifecycle for each observed state.
/// Assert: returns EscalationRequired with FailedRuntimeState, TransitionalRuntime(Starting), and TransitionalRuntime(Stopping) respectively while keeping the store record lapsed across all three inspection port calls.
#[test]
fn reconcile_escalates_failed_and_transitional_host_runtime_states() {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let inspect_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectService,
            }),
            ..Default::default()
        });
    let cmd_view = build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
        operation: Some(LifecycleOperationKind::StartService),
        ..Default::default()
    });
    let obs_ts = BASE_UNIX_MILLIS.saturating_add(LEASE_DURATION_MILLIS.saturating_add(2_000));
    let actions = [
        LifecycleServiceRuntimeState::Failed,
        LifecycleServiceRuntimeState::Starting,
        LifecycleServiceRuntimeState::Stopping,
    ]
    .into_iter()
    .map(|runtime_state| {
        PortAction::ReturnOutcome(build_lifecycle_outcome_product(
            LifecycleOutcomeProductConstructorParamsOverrides {
                form_descriptor: Some(inspect_plan.computed_outcome_form()),
                view: Some(LifecycleOutcomeView::ServiceOutcome(
                    build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
                        provisional: Some(false),
                        owner_principal: Some(cmd_view.owner_principal.clone()),
                        service_unit_id: Some(cmd_view.service_unit_id.clone()),
                        compatibility_suite_id: Some(cmd_view.compatibility_suite_id.clone()),
                        active_binary_commitment: Some(Some(cmd_view.binary_commitment.clone())),
                        registration_state: Some(
                            LifecycleServiceRegistrationState::InstalledEnabled,
                        ),
                        runtime_state: Some(runtime_state),
                        fencing_token: Some(FencingToken::initial()),
                        observed_at_unix_millis: Some(obs_ts),
                        ..Default::default()
                    }),
                )),
            },
        ))
    })
    .collect();
    let port = Arc::new(ScriptedLifecyclePort::new(actions));
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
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
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let run_key =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default()).run_key;
    let tok = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        run_key,
        stage_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x81_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(2_000));
    let cmd = build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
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

    // Act
    struct UnresolvableCaseResult {
        outcome: LifecycleReconcileSuccessReturn,
        expected_reason: LifecycleUnresolvableReason,
    }
    let expected_reasons = [
        LifecycleUnresolvableReason::FailedRuntimeState,
        LifecycleUnresolvableReason::TransitionalRuntime {
            runtime_state: LifecycleServiceRuntimeState::Starting,
        },
        LifecycleUnresolvableReason::TransitionalRuntime {
            runtime_state: LifecycleServiceRuntimeState::Stopping,
        },
    ];
    let results = expected_reasons.map(|expected_reason| UnresolvableCaseResult {
        outcome: poll_ready(reconcile_lifecycle(&deps, params.clone(), payload.clone()))
            .expect("unresolvable state must return EscalationRequired"),
        expected_reason,
    });

    // Assert
    for evaluated in results {
        assert_eq!(
            evaluated.outcome.resolution_kind(),
            LifecycleReconcileResolutionKind::OperatorEscalationRequired
        );
        match evaluated.outcome {
            LifecycleReconcileSuccessReturn::EscalationRequired(notice) => {
                assert_eq!(notice.lapsed_fencing_token, tok);
                assert_eq!(notice.reason, evaluated.expected_reason);
            }
            other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
            | LifecycleReconcileSuccessReturn::SettledFromHost(_)
            | LifecycleReconcileSuccessReturn::ObservedConflict(_)
            | LifecycleReconcileSuccessReturn::Resumed(_)) => {
                panic!("expected EscalationRequired, got {other:?}")
            }
        }
    }
    assert_eq!(port.call_count(), 3);
} // reconcile_escalates_failed_and_transitional_host_runtime_states

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-RECONCILE-HOST-APPLIED-DIRECT-SETTLEMENT
/// Contract: when InspectService or InspectLock proves the target mutation already settled on the host, reconciliation re-encodes the outcome with computed provisional flag, advances the fencing token via ResumeStageByKey, commits OutputProducts via SettleStageOutcome, and scrubs custodied single-use inputs without re-running the mutation.
/// Arrange: (a) lapsed Compensable InstallService with Required authorization custody observing ProvisionalPendingFinalize, and (b) lapsed AcquireLock observing HeldByCaller at lapsed_fencing_token.
/// Act: invoke reconcile_lifecycle on both lapsed stages, then invoke reconcile_lifecycle a second time on the InstallService key to prove durable settlement replay.
/// Assert: both first calls return SettledFromHost with monotonic advanced fencing token and matching provisional flag, only InspectService/InspectLock ran on ILifecyclePort, and the second call returns AlreadySettled without calling ILifecyclePort.
#[test]
fn reconcile_settles_applied_host_observations_directly_and_advances_fencing_token() {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let install_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: false,
            }),
            ..Default::default()
        });
    let inspect_svc_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectService,
            }),
            ..Default::default()
        });
    let lock_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::AcquireLock,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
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
    let svc_cmd_view = build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
        operation: Some(LifecycleOperationKind::InstallService),
        ..Default::default()
    });
    let svc_obs =
        build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
            form_descriptor: Some(inspect_svc_plan.computed_outcome_form()),
            view: Some(LifecycleOutcomeView::ServiceOutcome(
                build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
                    provisional: Some(false),
                    owner_principal: Some(svc_cmd_view.owner_principal.clone()),
                    service_unit_id: Some(svc_cmd_view.service_unit_id.clone()),
                    compatibility_suite_id: Some(svc_cmd_view.compatibility_suite_id.clone()),
                    active_binary_commitment: Some(Some(svc_cmd_view.binary_commitment.clone())),
                    registration_state: Some(
                        LifecycleServiceRegistrationState::ProvisionalPendingFinalize,
                    ),
                    runtime_state: Some(LifecycleServiceRuntimeState::Stopped),
                    fencing_token: Some(FencingToken::initial()),
                    observed_at_unix_millis: Some(obs_ts),
                    ..Default::default()
                }),
            )),
        });
    let lock_cmd_view = build_lifecycle_lock_command_view(LifecycleLockCommandViewOverrides {
        operation: Some(LifecycleOperationKind::AcquireLock),
        ..Default::default()
    });
    let lock_obs =
        build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
            form_descriptor: Some(inspect_lock_plan.computed_outcome_form()),
            view: Some(LifecycleOutcomeView::LockOutcome(
                build_lifecycle_lock_outcome_view(LifecycleLockOutcomeViewOverrides {
                    owner_principal: Some(lock_cmd_view.owner_principal.clone()),
                    service_unit_id: Some(lock_cmd_view.service_unit_id.clone()),
                    lock_status: Some(LifecycleLockStatus::HeldByCaller),
                    fencing_token: Some(FencingToken::initial()),
                    observed_at_unix_millis: Some(obs_ts),
                    ..Default::default()
                }),
            )),
        });
    let port = Arc::new(ScriptedLifecyclePort::new(vec![
        PortAction::ReturnOutcome(svc_obs),
        PortAction::ReturnOutcome(lock_obs),
    ]));
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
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
    let install_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(install_plan),
        ..Default::default()
    });
    let lock_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        store_call_params: Some(install_params.store_call_params.clone()),
        lifecycle_member: Some(LifecycleIdentifier::Systemd),
        stage_plan_params: Some(lock_plan),
    });
    let run_key =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default()).run_key;
    let svc_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x31_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x41_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let lock_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x32_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x42_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let auth_su_form = match install_plan.authorization_slot() {
        LifecycleAuthorizationSlotForm::Required(f) => f.single_use_form_descriptor(),
        LifecycleAuthorizationSlotForm::Absent => panic!("expected Required authorization slot"),
    };
    let custody_slot =
        build_single_use_custody_slot(SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(0_u16),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(auth_su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(auth_su_form),
                    material: Some(SingleUseMaterial::Public(vec![
                        0x77_u8;
                        auth_su_form
                            .declared_byte_length()
                    ])),
                },
            ))),
        });
    let svc_lapsed_tok = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &install_params.store_call_params,
        run_key,
        svc_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x82_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        Some(custody_slot),
        BASE_UNIX_MILLIS,
    );
    let lock_lapsed_tok = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &install_params.store_call_params,
        run_key,
        lock_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x83_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(2_000));
    let svc_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            form_descriptor: Some(install_plan.expected_command_form()),
            view: Some(LifecycleCommandView::DaemonService(svc_cmd_view)),
        });
    let lock_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            form_descriptor: Some(lock_plan.expected_command_form()),
            view: Some(LifecycleCommandView::SingleInstanceLock(lock_cmd_view)),
        });
    let svc_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(svc_key),
        observed_at_unix_millis: Some(obs_ts),
        target: Some(LifecycleReconcileTarget::InspectWithCommand(Box::new(
            build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
                target_command: Some(svc_cmd),
                fingerprint_check: Some(None),
            }),
        ))),
        ..Default::default()
    });
    let lock_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(lock_key),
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
    let svc_res = poll_ready(reconcile_lifecycle(
        &deps,
        install_params.clone(),
        svc_payload.clone(),
    ))
    .expect("applied service observation must settle");
    let lock_res = poll_ready(reconcile_lifecycle(&deps, lock_params, lock_payload))
        .expect("applied lock observation must settle");
    let replay_res = poll_ready(reconcile_lifecycle(&deps, install_params, svc_payload))
        .expect("second reconcile must replay settled outcome");

    // Assert
    assert_eq!(
        svc_res.resolution_kind(),
        LifecycleReconcileResolutionKind::SettledFromHostObservation
    );
    match svc_res {
        LifecycleReconcileSuccessReturn::SettledFromHost(obs) => {
            assert_eq!(obs.previous_lapsed_token, svc_lapsed_tok);
            assert_eq!(obs.settled_fencing_token.sequence(), 2);
            assert!(obs.output.outcome.form_descriptor().is_provisional());
        }
        other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
        | LifecycleReconcileSuccessReturn::ObservedConflict(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected SettledFromHost, got {other:?}")
        }
    }
    match lock_res {
        LifecycleReconcileSuccessReturn::SettledFromHost(obs) => {
            assert_eq!(obs.previous_lapsed_token, lock_lapsed_tok);
            assert_eq!(obs.settled_fencing_token.sequence(), 2);
            assert!(!obs.output.outcome.form_descriptor().is_provisional());
        }
        other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
        | LifecycleReconcileSuccessReturn::ObservedConflict(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected SettledFromHost, got {other:?}")
        }
    }
    assert_eq!(
        replay_res.resolution_kind(),
        LifecycleReconcileResolutionKind::AlreadySettledReplay
    );
    assert_eq!(
        port.recorded_operations(),
        vec![
            LifecycleOperationKind::InspectService,
            LifecycleOperationKind::InspectLock,
        ]
    );
} // reconcile_settles_applied_host_observations_directly_and_advances_fencing_token
