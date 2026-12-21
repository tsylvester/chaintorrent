//! Unit tests covering lapsed-lease custody-slot and input-fingerprint mismatch refusals for [`super::reconcile_lifecycle`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprintConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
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
    LifecycleAuthorizationKind, LifecycleCommandProductConstructorParamsOverrides,
    LifecycleCommandView, LifecycleIdentifier, LifecycleOperationKind,
    LifecyclePrimaryMutationOperation, LifecycleProductKeyedDigestParams,
    LifecycleServiceCommandViewOverrides, LifecycleSlotRelation, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanVerifiedParamsOverrides,
    build_lifecycle_command_product, build_lifecycle_service_command_view,
    build_lifecycle_stage_plan_params,
};

use super::test_harness::{
    BASE_UNIX_MILLIS, LEASE_DURATION_MILLIS, advance_store_clock, poll_ready,
    seed_in_flight_stage_lease,
};
use super::test_port_harness::{RecordingSubscriber, ScriptedLifecyclePort};
use super::{
    LifecycleFingerprintCheckOverrides, LifecycleInspectTargetOverrides,
    LifecycleReconcileDepsOverrides, LifecycleReconcileError, LifecycleReconcileMemberOverrides,
    LifecycleReconcileParamsOverrides, LifecycleReconcilePayloadOverrides,
    LifecycleReconcileTarget, LifecycleReconcileValidationError, build_lifecycle_fingerprint_check,
    build_lifecycle_inspect_target, build_lifecycle_reconcile_deps,
    build_lifecycle_reconcile_member, build_lifecycle_reconcile_params,
    build_lifecycle_reconcile_payload, reconcile_lifecycle,
};

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-LAPSED-SUMMARY-CUSTODY-OR-FINGERPRINT-MISMATCH
/// Contract: lapsed stage records emit "timing_policy.lease_duration_millis" and fail closed on custody slot count/form mismatch, expected_fingerprint mismatch, or command-only fingerprint_check mismatch on Absent-authorization stages ahead of OS port calls.
/// Arrange: lapsed stage leases with (a) unexpected custody slot vs Absent plan, (b) mismatched RawWrapper descriptor vs Required plan, (c) mismatched expected_fingerprint, and (d) mismatched command-only fingerprint_check on an Absent plan.
/// Act: invoke reconcile_lifecycle across all four mismatches under a recording tracing subscriber.
/// Assert: returns CustodySlotMismatch or RecordedFingerprintMismatch, emits "timing_policy.lease_duration_millis", and invokes ILifecyclePort zero times.
#[test]
fn reconcile_refuses_lapsed_custody_and_fingerprint_mismatches_and_emits_lease_event() {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let absent_plan =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::StartService,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            }),
            ..Default::default()
        });
    let required_plan =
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
    let absent_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(absent_plan),
        ..Default::default()
    });
    let required_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        store_call_params: Some(absent_params.store_call_params.clone()),
        lifecycle_member: Some(LifecycleIdentifier::Systemd),
        stage_plan_params: Some(required_plan),
    });
    let run_key =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default()).run_key;

    let wrong_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 64,
    };
    let key_extra_slot = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x1A_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x2A_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let key_bad_desc = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x1B_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x2B_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let key_bad_fp = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x1C_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x2C_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let extra_slot =
        build_single_use_custody_slot(SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(0_u16),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(wrong_su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_su_form),
                    material: Some(SingleUseMaterial::Public(vec![0xAB_u8; 64])),
                },
            ))),
        });
    let bad_desc_slot =
        build_single_use_custody_slot(SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(0_u16),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(wrong_su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_su_form),
                    material: Some(SingleUseMaterial::Public(vec![0xCD_u8; 64])),
                },
            ))),
        });
    let recorded_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x53_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &absent_params.store_call_params,
        run_key,
        key_extra_slot,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x51_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        Some(extra_slot),
        BASE_UNIX_MILLIS,
    );
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &absent_params.store_call_params,
        run_key,
        key_bad_desc,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x52_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        Some(bad_desc_slot),
        BASE_UNIX_MILLIS,
    );
    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &absent_params.store_call_params,
        run_key,
        key_bad_fp,
        recorded_fp,
        None,
        BASE_UNIX_MILLIS,
    );

    advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(1_000));
    let observed_at = BASE_UNIX_MILLIS.saturating_add(LEASE_DURATION_MILLIS.saturating_add(1_000));
    let expected_wrong_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x99_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let check = build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides::default());
    let cmd = build_lifecycle_command_product(LifecycleCommandProductConstructorParamsOverrides {
        form_descriptor: Some(absent_plan.expected_command_form()),
        view: Some(LifecycleCommandView::DaemonService(
            build_lifecycle_service_command_view(LifecycleServiceCommandViewOverrides {
                operation: Some(LifecycleOperationKind::StartService),
                ..Default::default()
            }),
        )),
    });
    let computed_cmd_fp = cmd
        .input_fingerprint(LifecycleProductKeyedDigestParams {
            secret: &check.secret,
            digest_key: check.digest_key.expose_secret_bytes(),
            context: check.context.as_slice(),
        })
        .expect("command fingerprint must compute");
    let extra_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(key_extra_slot),
        observed_at_unix_millis: Some(observed_at),
        expected_fingerprint: Some(None),
        target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
        ..Default::default()
    });
    let desc_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(key_bad_desc),
        observed_at_unix_millis: Some(observed_at),
        expected_fingerprint: Some(None),
        target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
        ..Default::default()
    });
    let expected_fp_payload =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(key_bad_fp),
            observed_at_unix_millis: Some(observed_at),
            expected_fingerprint: Some(Some(expected_wrong_fp)),
            target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
            ..Default::default()
        });
    let cmd_fp_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(key_bad_fp),
        observed_at_unix_millis: Some(observed_at),
        expected_fingerprint: Some(None),
        target: Some(LifecycleReconcileTarget::InspectWithCommand(Box::new(
            build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
                target_command: Some(cmd),
                fingerprint_check: Some(Some(check)),
            }),
        ))),
        ..Default::default()
    });
    let capture = RecordingSubscriber::new_capture();

    // Act
    let (extra_res, desc_res, expected_fp_res, cmd_fp_res) =
        tracing::subscriber::with_default(capture.subscriber, || {
            let r1 = poll_ready(reconcile_lifecycle(
                &deps,
                absent_params.clone(),
                extra_payload,
            ));
            let r2 = poll_ready(reconcile_lifecycle(&deps, required_params, desc_payload));
            let r3 = poll_ready(reconcile_lifecycle(
                &deps,
                absent_params.clone(),
                expected_fp_payload,
            ));
            let r4 = poll_ready(reconcile_lifecycle(&deps, absent_params, cmd_fp_payload));
            (r1, r2, r3, r4)
        });

    // Assert
    assert_eq!(
        extra_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::CustodySlotMismatch {
                expected_slots: 0,
                actual_slots: 1,
            }
        )))
    );
    assert_eq!(
        desc_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::CustodySlotMismatch {
                expected_slots: 1,
                actual_slots: 1,
            }
        )))
    );
    assert_eq!(
        expected_fp_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::RecordedFingerprintMismatch {
                recorded: recorded_fp,
                computed: expected_wrong_fp,
            }
        )))
    );
    assert_eq!(
        cmd_fp_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::RecordedFingerprintMismatch {
                recorded: recorded_fp,
                computed: computed_cmd_fp,
            }
        )))
    );
    assert_eq!(port.call_count(), 0);
    let captured = capture.events.lock().expect("lock events");
    assert!(
        captured
            .iter()
            .any(|e| e.name == "timing_policy.lease_duration_millis")
    );
} // reconcile_refuses_lapsed_custody_and_fingerprint_mismatches_and_emits_lease_event
