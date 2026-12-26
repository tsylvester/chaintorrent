//! Unit tests covering observed conflict settlements and `NoEffectObserved` single-use custody release for [`super::reconcile_lifecycle`].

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
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_principal_id,
};

use crate::declaration::{
    LifecycleAuthorizationKind, LifecycleAuthorizationSlotForm,
    LifecycleCommandProductConstructorParamsOverrides, LifecycleCommandView,
    LifecycleEncodingVersion, LifecycleIdentifier, LifecycleInspectionOperation,
    LifecycleLockCommandViewOverrides, LifecycleLockOutcomeViewOverrides, LifecycleLockStatus,
    LifecycleOperationKind, LifecycleOutcomeProductConstructorParamsOverrides,
    LifecycleOutcomeView, LifecyclePrimaryMutationOperation, LifecycleSagaCompletionOperation,
    LifecycleServiceCommandViewOverrides, LifecycleServiceOutcomeViewOverrides,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState, LifecycleSlotRelation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, LifecycleTargetKind,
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
    LifecycleReconcilePayloadOverrides, LifecycleReconcileSuccessReturn, LifecycleReconcileTarget,
    OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH, build_lifecycle_inspect_target,
    build_lifecycle_reconcile_deps, build_lifecycle_reconcile_member,
    build_lifecycle_reconcile_params, build_lifecycle_reconcile_payload, reconcile_lifecycle,
};

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-RECONCILE-HOST-CONFLICT-OBSERVED-SETTLEMENT
/// Contract: definitive host conflicts commit 13-byte ObservedServiceSettlement facts (CounterpartyStateOccupied, NoEffectObserved releasing single-use custody, and RevertedOnServiceState) with zero stored errors or error codes.
/// Arrange: (a) StartService with Required custody observing NotInstalled (-> NoEffectObserved releasing custody slot), (b) FinalizeService observing NotInstalled (-> RevertedOnServiceState), and (c) AcquireLock observing HeldByOtherInstance / differing principal / AheadOfGrant (-> CounterpartyStateOccupied).
/// Act: invoke reconcile_lifecycle across all three lapsed stages.
/// Assert: each returns ObservedConflict with exact 13-byte big-endian fact encoding and expected ObservedSettlementFactKind, with NoEffectObserved releasing the single-use wrapper intact at slot 0 and the other conflicts returning empty released custody.
#[test]
fn reconcile_commits_observed_conflict_settlements_and_releases_no_effect_custody() {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let start_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            authorization: LifecycleStageAuthorizationSpec::Required {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
            },
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let finalize_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                operation: LifecycleSagaCompletionOperation::FinalizeService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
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
    let svc_cmd_view = build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
        operation: Some(LifecycleOperationKind::StartService),
        ..Default::default()
    });
    let not_installed_obs =
        build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
            form_descriptor: Some(inspect_svc_plan.computed_outcome_form()),
            view: Some(LifecycleOutcomeView::ServiceOutcome(
                build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
                    provisional: Some(false),
                    owner_principal: Some(svc_cmd_view.owner_principal.clone()),
                    service_unit_id: Some(svc_cmd_view.service_unit_id.clone()),
                    compatibility_suite_id: Some(svc_cmd_view.compatibility_suite_id.clone()),
                    active_binary_commitment: Some(None),
                    registration_state: Some(LifecycleServiceRegistrationState::NotInstalled),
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
    let other_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0xEE_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let occupied_lock_obs =
        build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
            form_descriptor: Some(inspect_lock_plan.computed_outcome_form()),
            view: Some(LifecycleOutcomeView::LockOutcome(
                build_lifecycle_lock_outcome_view(LifecycleLockOutcomeViewOverrides {
                    owner_principal: Some(other_principal),
                    service_unit_id: Some(lock_cmd_view.service_unit_id.clone()),
                    lock_status: Some(LifecycleLockStatus::HeldByOtherInstance),
                    fencing_token: Some(FencingToken::initial().advance().expect("advance")),
                    observed_at_unix_millis: Some(obs_ts),
                    ..Default::default()
                }),
            )),
        });
    let port: super::SharedLifecyclePort = Arc::new(ScriptedLifecyclePort::new(vec![
        PortAction::ReturnOutcome(not_installed_obs.clone()),
        PortAction::ReturnOutcome(not_installed_obs),
        PortAction::ReturnOutcome(occupied_lock_obs),
    ]));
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
            build_lifecycle_reconcile_member(port, LifecycleReconcileMemberOverrides::default()),
        )])),
    });
    let start_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(start_plan),
        ..Default::default()
    });
    let finalize_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        store_call_params: Some(start_params.store_call_params.clone()),
        lifecycle_member: Some(LifecycleIdentifier::Systemd),
        stage_plan_params: Some(finalize_plan),
    });
    let lock_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        store_call_params: Some(start_params.store_call_params.clone()),
        lifecycle_member: Some(LifecycleIdentifier::Systemd),
        stage_plan_params: Some(lock_plan),
    });
    let run_key =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default()).run_key;
    let start_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x40_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x50_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let fin_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            correlation_id: Some([0x41_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x51_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let lock_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x42_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x52_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let auth_su_form = match start_plan.authorization_slot() {
        LifecycleAuthorizationSlotForm::Required(f) => f.single_use_form_descriptor(),
        LifecycleAuthorizationSlotForm::Absent => panic!("expected Required authorization"),
    };
    let expected_released_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(auth_su_form),
            material: Some(SingleUseMaterial::Public(vec![
                0x55_u8;
                auth_su_form
                    .declared_byte_length()
            ])),
        });
    let custody_slot =
        build_single_use_custody_slot(SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(0_u16),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(auth_su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(auth_su_form),
                    material: Some(SingleUseMaterial::Public(vec![
                        0x55_u8;
                        auth_su_form
                            .declared_byte_length()
                    ])),
                },
            ))),
        });
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &start_params.store_call_params,
        run_key,
        start_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x91_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        Some(custody_slot),
        BASE_UNIX_MILLIS,
    );
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &start_params.store_call_params,
        run_key,
        fin_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x92_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &start_params.store_call_params,
        run_key,
        lock_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x93_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(2_000));
    let start_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            form_descriptor: Some(start_plan.expected_command_form()),
            view: Some(LifecycleCommandView::DaemonService(svc_cmd_view.clone())),
        });
    let mut fin_cmd_view = svc_cmd_view;
    fin_cmd_view.operation = LifecycleOperationKind::FinalizeService;
    let fin_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            form_descriptor: Some(finalize_plan.expected_command_form()),
            view: Some(LifecycleCommandView::DaemonService(fin_cmd_view)),
        });
    let lock_cmd =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            form_descriptor: Some(lock_plan.expected_command_form()),
            view: Some(LifecycleCommandView::SingleInstanceLock(lock_cmd_view)),
        });

    // Act
    let start_res = poll_ready(reconcile_lifecycle(
        &deps,
        start_params,
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(start_key),
            observed_at_unix_millis: Some(obs_ts),
            target: Some(LifecycleReconcileTarget::InspectWithCommand(Box::new(
                build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
                    target_command: Some(start_cmd),
                    fingerprint_check: Some(None),
                }),
            ))),
            ..Default::default()
        }),
    ))
    .expect("NoEffectObserved conflict must settle");
    let fin_res = poll_ready(reconcile_lifecycle(
        &deps,
        finalize_params,
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(fin_key),
            observed_at_unix_millis: Some(obs_ts),
            target: Some(LifecycleReconcileTarget::InspectWithCommand(Box::new(
                build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
                    target_command: Some(fin_cmd),
                    fingerprint_check: Some(None),
                }),
            ))),
            ..Default::default()
        }),
    ))
    .expect("RevertedOnServiceState conflict must settle");
    let lock_res = poll_ready(reconcile_lifecycle(
        &deps,
        lock_params,
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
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
        }),
    ))
    .expect("CounterpartyStateOccupied conflict must settle");

    // Assert
    match start_res {
        LifecycleReconcileSuccessReturn::ObservedConflict(c) => {
            assert_eq!(
                c.observed_outcome.fact_kind(),
                ObservedSettlementFactKind::NoEffectObserved
            );
            let fact_bytes = c
                .observed_outcome
                .observed_settlement()
                .observed_fact_bytes();
            assert_eq!(fact_bytes.len(), OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH);
            assert_eq!(fact_bytes[0], LifecycleEncodingVersion::V1.wire_code());
            assert_eq!(
                fact_bytes[1],
                LifecycleOperationKind::StartService.wire_code()
            );
            assert_eq!(
                fact_bytes[2],
                LifecycleTargetKind::DaemonService.wire_code()
            );
            assert_eq!(
                fact_bytes[3],
                LifecycleServiceRegistrationState::NotInstalled.wire_code()
            );
            assert_eq!(
                fact_bytes[4],
                LifecycleServiceRuntimeState::Stopped.wire_code()
            );
            assert_eq!(&fact_bytes[5..13], &1_u64.to_be_bytes());
            assert_eq!(c.released_unconsumed_inputs.raw_wrappers.len(), 1);
            assert_eq!(
                c.released_unconsumed_inputs.raw_wrappers[0].slot_index,
                0_u16
            );
            assert_eq!(
                c.released_unconsumed_inputs.raw_wrappers[0].slot_form,
                auth_su_form
            );
            assert_eq!(
                c.released_unconsumed_inputs.raw_wrappers[0].wrapper,
                expected_released_wrapper
            );
        }
        other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
        | LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected ObservedConflict, got {other:?}")
        }
    }
    match fin_res {
        LifecycleReconcileSuccessReturn::ObservedConflict(c) => {
            assert_eq!(
                c.observed_outcome.fact_kind(),
                ObservedSettlementFactKind::RevertedOnServiceState
            );
            let fact_bytes = c
                .observed_outcome
                .observed_settlement()
                .observed_fact_bytes();
            assert_eq!(fact_bytes.len(), OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH);
            assert_eq!(fact_bytes[0], LifecycleEncodingVersion::V1.wire_code());
            assert_eq!(
                fact_bytes[1],
                LifecycleOperationKind::FinalizeService.wire_code()
            );
            assert_eq!(
                fact_bytes[2],
                LifecycleTargetKind::DaemonService.wire_code()
            );
            assert_eq!(
                fact_bytes[3],
                LifecycleServiceRegistrationState::NotInstalled.wire_code()
            );
            assert_eq!(
                fact_bytes[4],
                LifecycleServiceRuntimeState::Stopped.wire_code()
            );
            assert_eq!(&fact_bytes[5..13], &1_u64.to_be_bytes());
            assert!(c.released_unconsumed_inputs.is_empty());
        }
        other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
        | LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected ObservedConflict, got {other:?}")
        }
    }
    match lock_res {
        LifecycleReconcileSuccessReturn::ObservedConflict(c) => {
            assert_eq!(
                c.observed_outcome.fact_kind(),
                ObservedSettlementFactKind::CounterpartyStateOccupied
            );
            let fact_bytes = c
                .observed_outcome
                .observed_settlement()
                .observed_fact_bytes();
            assert_eq!(fact_bytes.len(), OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH);
            assert_eq!(fact_bytes[0], LifecycleEncodingVersion::V1.wire_code());
            assert_eq!(
                fact_bytes[1],
                LifecycleOperationKind::AcquireLock.wire_code()
            );
            assert_eq!(
                fact_bytes[2],
                LifecycleTargetKind::SingleInstanceLock.wire_code()
            );
            assert_eq!(
                fact_bytes[3],
                LifecycleLockStatus::HeldByOtherInstance.wire_code()
            );
            assert_eq!(fact_bytes[4], 0_u8);
            assert_eq!(&fact_bytes[5..13], &2_u64.to_be_bytes());
            assert!(c.released_unconsumed_inputs.is_empty());
        }
        other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
        | LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected ObservedConflict, got {other:?}")
        }
    }
} // reconcile_commits_observed_conflict_settlements_and_releases_no_effect_custody
