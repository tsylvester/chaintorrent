//! Unit tests covering unsupported inspection escalation (`MIN_ISSUED_AT_UNIX_MILLIS` scan) and host-inspection error mapping for [`super::reconcile_lifecycle`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyPrimitiveError,
    IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_input_fingerprint, build_stage_idempotency_key,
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

use crate::declaration::{
    LifecycleCommandProductConstructorParamsOverrides, LifecycleCommandView,
    LifecycleDeclarationError, LifecycleIdentifier, LifecycleInspectionOperation,
    LifecycleMemberDeclaration, LifecycleMemberDeclarationBoundaryParamsOverrides,
    LifecycleOperationKind, LifecycleOutcomeProductConstructorParamsOverrides,
    LifecycleOutcomeView, LifecyclePrimaryMutationOperation, LifecycleServiceCommandViewOverrides,
    LifecycleServiceOutcomeViewOverrides, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, LifecycleTargetKind,
    LifecycleUnitNameConstructorParamsOverrides, build_lifecycle_command_product,
    build_lifecycle_member_declaration_boundary_params, build_lifecycle_outcome_product,
    build_lifecycle_service_command_view, build_lifecycle_service_outcome_view,
    build_lifecycle_stage_plan_params, build_lifecycle_unit_name,
    wrap_untrusted_lifecycle_outcome_bytes,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, SampleLifecycleMemberError,
};

use super::test_harness::{
    BASE_UNIX_MILLIS, LEASE_DURATION_MILLIS, advance_store_clock, poll_ready,
    seed_in_flight_stage_lease,
};
use super::test_port_harness::{PortAction, ScriptedLifecyclePort};
use super::{
    LifecycleInspectTargetOverrides, LifecycleReconcileDepsOverrides, LifecycleReconcileError,
    LifecycleReconcileMemberOverrides, LifecycleReconcileParamsOverrides,
    LifecycleReconcilePayloadOverrides, LifecycleReconcileResolutionKind,
    LifecycleReconcileSuccessReturn, LifecycleReconcileTarget, LifecycleReconcileValidationError,
    LifecycleUnresolvableReason, build_lifecycle_inspect_target, build_lifecycle_reconcile_deps,
    build_lifecycle_reconcile_member, build_lifecycle_reconcile_params,
    build_lifecycle_reconcile_payload, reconcile_lifecycle,
};

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-RECONCILE-INSPECTION-UNSUPPORTED-WITHOUT-CRASH-REPETITION
/// Contract: when a lapsed stage (including a key at MIN_ISSUED_AT_UNIX_MILLIS discovered via paginated scan) targets a member omitting InspectService and crash_repetition_admitted is false, reconciliation returns EscalationRequired(InspectionUnsupportedWithoutCrashRepetition) without invoking ILifecyclePort.
/// Arrange: store seeded with three lapsed leases at MIN_ISSUED_AT_UNIX_MILLIS (with scan_batch_limit = 1 forcing pagination) and a LifecycleMemberDeclaration omitting InspectService paired with crash_repetition_admitted = false.
/// Act: invoke reconcile_lifecycle on the third MIN_ISSUED_AT_UNIX_MILLIS key.
/// Assert: returns Ok(EscalationRequired) carrying InspectionUnsupportedWithoutCrashRepetition { member: Systemd, operation: StartService } with zero ILifecyclePort invocations.
#[test]
fn reconcile_escalates_when_inspection_unsupported_without_crash_repetition_including_min_ts_scan()
{
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(MIN_ISSUED_AT_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let cloned_port = Arc::clone(&port);
    let base_decl =
        build_lifecycle_reconcile_member(cloned_port, LifecycleReconcileMemberOverrides::default())
            .declaration;
    let mut ops_without_inspect = base_decl.accepted_operations().clone();
    ops_without_inspect.remove(&LifecycleOperationKind::InspectService);
    let decl_no_inspect =
        LifecycleMemberDeclaration::try_new(build_lifecycle_member_declaration_boundary_params(
            LifecycleMemberDeclarationBoundaryParamsOverrides {
                accepted_operations: Some(ops_without_inspect),
                finality_declaration: Some(base_decl.finality_declaration()),
                ..Default::default()
            },
        ))
        .expect("member declaration without InspectService must be valid");
    let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: false,
        }),
        ..Default::default()
    });
    let registered_port = Arc::clone(&port);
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
            decl_no_inspect.identifier(),
            build_lifecycle_reconcile_member(
                registered_port,
                LifecycleReconcileMemberOverrides {
                    declaration: Some(decl_no_inspect),
                },
            ),
        )])),
    });
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(plan),
        ..Default::default()
    });
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        issued_at_unix_millis: Some(MIN_ISSUED_AT_UNIX_MILLIS),
        ..Default::default()
    });
    let mut target_key = None;
    let mut target_token = None;
    for salt in [1_u8, 2_u8, 3_u8] {
        let key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                correlation_id: Some([0x11_u8.wrapping_add(salt); CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some(
                    [0x22_u8.wrapping_add(salt); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                ),
                issued_at_unix_millis: Some(MIN_ISSUED_AT_UNIX_MILLIS),
            },
        );
        let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x60_u8.wrapping_add(salt); KEYED_DIGEST_BYTE_LENGTH]),
            })),
        });
        let tok = seed_in_flight_stage_lease(
            &deps.idempotency_store,
            &params.store_call_params,
            run_key,
            key,
            fp,
            None,
            MIN_ISSUED_AT_UNIX_MILLIS,
        );
        target_key = Some(key);
        target_token = Some(tok);
    }
    advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(1_000));
    let observed_at = MIN_ISSUED_AT_UNIX_MILLIS
        .saturating_add(LEASE_DURATION_MILLIS)
        .saturating_add(1_000);
    let stage_key = target_key.expect("seeded key");
    let payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(stage_key),
        observed_at_unix_millis: Some(observed_at),
        scan_batch_limit: Some(1_u16),
        target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
        ..Default::default()
    });

    // Act
    let result = poll_ready(reconcile_lifecycle(&deps, params, payload))
        .expect("unsupported inspection without crash repetition must escalate");

    // Assert
    assert_eq!(
        result.resolution_kind(),
        LifecycleReconcileResolutionKind::OperatorEscalationRequired
    );
    match result {
        LifecycleReconcileSuccessReturn::EscalationRequired(notice) => {
            assert_eq!(notice.stage_key, stage_key);
            assert_eq!(notice.lapsed_fencing_token, target_token.expect("token"));
            assert_eq!(
                notice.reason,
                LifecycleUnresolvableReason::InspectionUnsupportedWithoutCrashRepetition {
                    member: LifecycleIdentifier::Systemd,
                    operation: LifecycleOperationKind::StartService,
                }
            );
        }
        other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
        | LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::ObservedConflict(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)) => {
            panic!("expected EscalationRequired, got {other:?}")
        }
    }
    assert_eq!(port.call_count(), 0);
} // reconcile_escalates_when_inspection_unsupported_without_crash_repetition_including_min_ts_scan

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-RECONCILE-HOST-INSPECTION-PORT-OR-RECEIPT-ERROR
/// Contract: inspection child-key derivation errors, ILifecyclePort errors, malformed inspection outcomes, and mismatched (target_kind, service_unit_id) inspection responses fail without mutating the lapsed store record.
/// Arrange: lapsed stage lease with (a) observed_at_unix_millis < stage_key.issued_at_unix_millis() triggering ChildTimestampPrecedesParent, (b) port returning PreEffectFailure with downcastable member error, (c) port returning malformed outcome bytes, and (d) port returning an outcome for a different LifecycleUnitName.
/// Act: invoke reconcile_lifecycle across all four failure modes.
/// Assert: returns IdempotencyPrimitive(ChildTimestampPrecedesParent), whole-error LifecyclePort (recovering the downcastable member error), SettledOutcomeDecode, and UnexpectedInspectionTarget across three port invocations.
#[test]
fn reconcile_maps_host_inspection_child_key_port_decode_and_target_errors() {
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
    let sample_err = SampleLifecycleMemberError {
        adapter: LifecycleIdentifier::Systemd,
        operation: LifecycleOperationKind::InspectService,
    };
    let port_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyMemberSource {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            member_source: Box::new(sample_err),
            unconsumed_authorization: None,
        },
    });
    let expected_port_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyMemberSource {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            member_source: Box::new(sample_err),
            unconsumed_authorization: None,
        },
    });
    let malformed_outcome =
        wrap_untrusted_lifecycle_outcome_bytes(inspect_plan.computed_outcome_form(), vec![0xEE_u8]);
    let cmd_view = build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
        operation: Some(LifecycleOperationKind::StartService),
        ..Default::default()
    });
    let expected_unit = cmd_view.service_unit_id.clone();
    let other_unit = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("chaintorrent.other-unit".to_owned()),
    });
    let wrong_unit_outcome =
        build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
            form_descriptor: Some(inspect_plan.computed_outcome_form()),
            view: Some(LifecycleOutcomeView::ServiceOutcome(
                build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
                    provisional: Some(false),
                    owner_principal: Some(cmd_view.owner_principal.clone()),
                    service_unit_id: Some(other_unit.clone()),
                    compatibility_suite_id: Some(cmd_view.compatibility_suite_id.clone()),
                    active_binary_commitment: Some(Some(cmd_view.binary_commitment.clone())),
                    registration_state: Some(LifecycleServiceRegistrationState::InstalledEnabled),
                    runtime_state: Some(LifecycleServiceRuntimeState::Running),
                    fencing_token: Some(cmd_view.fencing_token),
                    observed_at_unix_millis: Some(BASE_UNIX_MILLIS.saturating_add(10_000)),
                    ..Default::default()
                }),
            )),
        });
    let port = Arc::new(ScriptedLifecyclePort::new(vec![
        PortAction::ReturnError(port_err),
        PortAction::ReturnOutcome(malformed_outcome),
        PortAction::ReturnOutcome(wrong_unit_outcome),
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
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(plan),
        ..Default::default()
    });
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS.saturating_add(100)),
            ..Default::default()
        },
    );
    let run_key =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default()).run_key;
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        run_key,
        stage_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x71_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(2_000));
    let cmd_product =
        build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
            form_descriptor: Some(plan.expected_command_form()),
            view: Some(LifecycleCommandView::DaemonService(cmd_view)),
        });
    let inspect_target = LifecycleReconcileTarget::InspectWithCommand(Box::new(
        build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
            target_command: Some(cmd_product),
            fingerprint_check: Some(None),
        }),
    ));
    let good_obs = BASE_UNIX_MILLIS.saturating_add(LEASE_DURATION_MILLIS.saturating_add(2_000));

    // Act
    let child_err_res = poll_ready(reconcile_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(stage_key),
            observed_at_unix_millis: Some(BASE_UNIX_MILLIS),
            target: Some(inspect_target.clone()),
            ..Default::default()
        }),
    ));
    let port_err_res = poll_ready(reconcile_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(stage_key),
            observed_at_unix_millis: Some(good_obs),
            target: Some(inspect_target.clone()),
            ..Default::default()
        }),
    ));
    let decode_err_res = poll_ready(reconcile_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(stage_key),
            observed_at_unix_millis: Some(good_obs),
            target: Some(inspect_target.clone()),
            ..Default::default()
        }),
    ));
    let unit_err_res = poll_ready(reconcile_lifecycle(
        &deps,
        params,
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(stage_key),
            observed_at_unix_millis: Some(good_obs),
            target: Some(inspect_target),
            ..Default::default()
        }),
    ));

    // Assert
    assert_eq!(
        child_err_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ChildTimestampPrecedesParent {
                    parent_issued_at_unix_millis: BASE_UNIX_MILLIS.saturating_add(100),
                    child_issued_at_unix_millis: BASE_UNIX_MILLIS,
                }
            )
        )))
    );
    assert_eq!(
        &port_err_res,
        &Err(LifecycleReconcileError::LifecyclePort(Box::new(
            expected_port_err
        )))
    );
    let surfaced_port_err = port_err_res
        .expect_err("port error must surface")
        .into_lifecycle_error()
        .expect("must wrap LifecycleError");
    assert_eq!(
        surfaced_port_err.downcast_member_source::<SampleLifecycleMemberError>(),
        Some(&sample_err)
    );
    assert_eq!(
        decode_err_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::SettledOutcomeDecode(
                LifecycleDeclarationError::UnsupportedEncodingVersion { wire_code: 0xEE }
            )
        )))
    );
    assert_eq!(
        unit_err_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::UnexpectedInspectionTarget {
                expected_target: LifecycleTargetKind::DaemonService,
                actual_target: LifecycleTargetKind::DaemonService,
                expected_unit,
                actual_unit: other_unit,
            }
        )))
    );
    assert_eq!(port.call_count(), 3);
} // reconcile_maps_host_inspection_child_key_port_decode_and_target_errors
