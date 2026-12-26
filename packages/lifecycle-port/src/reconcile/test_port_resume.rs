//! Unit tests covering key-only port resumption outcomes, port error propagation, and store settlement confirmation for [`super::reconcile_lifecycle`].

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
    LifecycleIdentifier, LifecycleOperationKind, LifecycleOutcomeProductConstructorParamsOverrides,
    LifecycleOutcomeView, LifecyclePrimaryMutationOperation, LifecycleServiceCommandViewOverrides,
    LifecycleServiceOutcomeViewOverrides, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_outcome_product,
    build_lifecycle_service_command_view, build_lifecycle_service_outcome_view,
    build_lifecycle_stage_plan_params,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleVerifiedPreCustodyRefusalDetail,
};

use super::test_harness::{
    BASE_UNIX_MILLIS, LEASE_DURATION_MILLIS, advance_store_clock, poll_ready,
    seed_in_flight_stage_lease,
};
use super::test_port_harness::{PortAction, ScriptedLifecyclePort, SettleInStoreAction};
use super::{
    LifecycleReconcileDepsOverrides, LifecycleReconcileError, LifecycleReconcileMemberOverrides,
    LifecycleReconcileParamsOverrides, LifecycleReconcilePayloadOverrides,
    LifecycleReconcileResolutionKind, LifecycleReconcileSuccessReturn, LifecycleReconcileTarget,
    build_lifecycle_reconcile_deps, build_lifecycle_reconcile_member,
    build_lifecycle_reconcile_params, build_lifecycle_reconcile_payload, reconcile_lifecycle,
};

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-RECONCILE-RESUME-THROUGH-PORT-ERROR, BRANCH-RECONCILE-RESUME-THROUGH-PORT-AND-SETTLE
/// Contract: PendingExecution or ResumeByKeyOnly dispatches ILifecyclePort::invoke(ResumeByKey), surfacing port errors verbatim, confirming store settlement when the port already settled, and committing SettleStageOutcome when the port left the store unsettled.
/// Arrange: three lapsed StartService stage leases: (a) port returns LiveLeaseConflict error, (b) port settles the store record itself and returns valid outcome, and (c) port returns valid outcome without settling the store record.
/// Act: invoke reconcile_lifecycle across all three stages.
/// Assert: (a) equals whole outer LifecyclePort(LiveLeaseConflict) error, (b) returns Ok(Resumed) with the store's settled_fencing_token, (c) commits SettleStageOutcome under the advanced fencing token and returns Ok(Resumed), and ILifecyclePort is called three times.
#[test]
fn reconcile_resumes_through_port_surfaces_errors_and_confirms_or_commits_settlement() {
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
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(plan),
        ..Default::default()
    });
    let obs_ts = BASE_UNIX_MILLIS.saturating_add(LEASE_DURATION_MILLIS.saturating_add(2_000));
    let cmd_view = build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
        operation: Some(LifecycleOperationKind::StartService),
        ..Default::default()
    });
    let resumed_outcome =
        build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
            form_descriptor: Some(plan.computed_outcome_form()),
            view: Some(LifecycleOutcomeView::ServiceOutcome(
                build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
                    provisional: Some(plan.computed_outcome_form().is_provisional()),
                    owner_principal: Some(cmd_view.owner_principal),
                    service_unit_id: Some(cmd_view.service_unit_id),
                    compatibility_suite_id: Some(cmd_view.compatibility_suite_id),
                    active_binary_commitment: Some(Some(cmd_view.binary_commitment)),
                    registration_state: Some(LifecycleServiceRegistrationState::InstalledEnabled),
                    runtime_state: Some(LifecycleServiceRuntimeState::Running),
                    fencing_token: Some(FencingToken::initial().advance().expect("advance")),
                    observed_at_unix_millis: Some(obs_ts),
                    ..Default::default()
                }),
            )),
        });
    let run_key =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default()).run_key;
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xA2_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let port_conflict_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
            unconsumed_authorization: None,
        },
    });
    let expected_port_conflict_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
            unconsumed_authorization: None,
        },
    });
    let port = Arc::new(ScriptedLifecyclePort::new(vec![
        PortAction::ReturnError(port_conflict_err),
        PortAction::SettleInStoreAndReturn(Box::new(SettleInStoreAction {
            substitute: substitute.clone(),
            store_params: params.store_call_params.clone(),
            run_key,
            fingerprint: fp_b,
            settled_at_unix_millis: obs_ts,
            outcome: resumed_outcome.clone(),
        })),
        PortAction::ReturnOutcome(resumed_outcome.clone()),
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
    let key_a = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x50_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x60_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let key_b = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x51_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x61_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let key_c = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x52_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x62_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        run_key,
        key_a,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0xA1_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        run_key,
        key_b,
        fp_b,
        None,
        BASE_UNIX_MILLIS,
    );
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        run_key,
        key_c,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0xA3_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(2_000));

    // Act
    let err_res = poll_ready(reconcile_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(key_a),
            observed_at_unix_millis: Some(obs_ts),
            target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
            ..Default::default()
        }),
    ));
    let settled_by_port_res = poll_ready(reconcile_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(key_b),
            observed_at_unix_millis: Some(obs_ts),
            target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
            ..Default::default()
        }),
    ))
    .expect("port-settled resume must succeed");
    let settled_by_reconcile_res = poll_ready(reconcile_lifecycle(
        &deps,
        params,
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(key_c),
            observed_at_unix_millis: Some(obs_ts),
            target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
            ..Default::default()
        }),
    ))
    .expect("reconcile-settled resume must succeed");

    // Assert
    assert_eq!(
        err_res,
        Err(LifecycleReconcileError::LifecyclePort(Box::new(
            expected_port_conflict_err
        )))
    );
    assert_eq!(
        settled_by_port_res.resolution_kind(),
        LifecycleReconcileResolutionKind::ResumedThroughPort
    );
    match settled_by_port_res {
        LifecycleReconcileSuccessReturn::Resumed(r) => {
            assert_eq!(r.settled_fencing_token.sequence(), 2);
            assert_eq!(r.output.outcome, resumed_outcome);
        }
        other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
        | LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::ObservedConflict(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected Resumed, got {other:?}")
        }
    }
    match settled_by_reconcile_res {
        LifecycleReconcileSuccessReturn::Resumed(r) => {
            assert_eq!(r.settled_fencing_token.sequence(), 2);
            assert_eq!(r.output.outcome, resumed_outcome);
        }
        other @ (LifecycleReconcileSuccessReturn::AlreadySettled(_)
        | LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::ObservedConflict(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected Resumed, got {other:?}")
        }
    }
    assert_eq!(port.call_count(), 3);
} // reconcile_resumes_through_port_surfaces_errors_and_confirms_or_commits_settlement
