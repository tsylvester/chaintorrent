//! Pre-custody acceptance, execution-scope, inspection-resume, and receipt-decoding refusal tests with single-use move recovery and secret-free telemetry proofs for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind, LifecycleAuthorizationView,
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
    LifecycleFamilyInput, LifecycleHostPlatform, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleLockCommandView, LifecycleLockScope,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
    LifecycleSlotRelation, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams, LifecycleUnitName,
    LifecycleUnitNameConstructorParams, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
    wrap_untrusted_lifecycle_command_bytes,
};
use lifecycle_port::error::{LifecycleDisposition, LifecycleReceiptSlot, LifecycleRefusalDetail};
use lifecycle_port::port::{ILifecyclePort, LifecyclePayload, LifecyclePortParams};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::merkle_commitment::MerkleCodecKind;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{ScheduledTaskLifecycleError, ScheduledTaskSupervisorFailureKind};

use super::interface::SCHEDULED_TASK_TRACING_TARGET;
use super::mock::build_scheduled_task_lifecycle_adapter;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("current-thread paused tokio runtime builds")
        .block_on(future)
}

fn test_principal(fill: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("20-byte EVM principal is valid")
}

fn test_unit(name: &str) -> LifecycleUnitName {
    LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: name.to_owned(),
    })
    .expect("unit name is valid")
}

fn test_exec_key(scope: ExecutionIdempotencyScopeKind, tag: u8) -> ExecutionStageIdempotencyKey {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind: scope,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
    })
    .expect("stage idempotency key is valid")
}

fn test_lock_command(
    operation: LifecycleOperationKind,
    principal: PrincipalId,
    unit: LifecycleUnitName,
) -> LifecycleCommandProduct {
    let view = LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
        operation,
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        owner_principal: principal,
        service_unit_id: unit,
        fencing_token: FencingToken::initial(),
        lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
    });
    LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: view.form_descriptor(),
        view,
    })
    .expect("lock command is valid")
}

fn test_authorization(
    principal: PrincipalId,
    unit: LifecycleUnitName,
    nonce: [u8; 32],
    min_fence: FencingToken,
) -> SingleUseLifecycleAuthorizationProduct {
    let form_descriptor = LifecycleAuthorizationFormDescriptor {
        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor,
            view: LifecycleAuthorizationView {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                owner_principal: principal,
                service_unit_id: unit,
                confirmation_nonce: nonce,
                minimum_fencing_token: min_fence,
                issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
            },
        },
    )
    .expect("authorization product is valid")
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-PRE-CUSTODY-ACCEPTANCE-REFUSAL, BRANCH-INVOKE-EXECUTION-SCOPE-OR-INSPECTION-RESUME-REFUSAL, BRANCH-INVOKE-RECEIPT-DECODE-OR-SLOT-RELATION-REFUSAL
/// Contract: ILifecyclePort::invoke refuses unaccepted platform forms, mismatched execution scopes, ResumeByKey on inspections, and malformed command/authorization receipts before custody while recovering move-only SingleUseLifecycleAuthorizationProduct intact and emitting secret-free outcome="err" events.
/// Arrange: a built ScheduledTaskLifecycleAdapter, a Fresh AcquireLock payload with a recognizable nonce marker, an unaccepted Linux plan, a SagaFinalizer scope key on AcquireLock, a ResumeByKey InspectLock payload, and a malformed command encoding.
/// Act: arm telemetry_capture::capture::arm and invoke all four refusal paths on a current-thread tokio runtime.
/// Assert: every refusal returns ValueRefusal with unconsumed authorization recovered intact where supplied, and captured telemetry records outer spans and outcome="err" events with zero raw nonce bytes and zero duration fields.
#[test]
fn invoke_pre_custody_refusals_recover_authorization_and_emit_secret_free_telemetry() {
    run_async(async {
        // Arrange
        let adapter = build_scheduled_task_lifecycle_adapter(Default::default());
        let principal = test_principal(0x31);
        let unit = test_unit("chaintorrent.pre.custody");
        let nonce = *b"NONCE_SECRET_MUST_NOT_LEAK_01234";

        let linux_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::AcquireLock,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: false,
            },
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });
        let windows_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::AcquireLock,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: false,
            },
            host_platform: LifecycleHostPlatform::Windows,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });
        let inspect_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectLock,
            },
            host_platform: LifecycleHostPlatform::Windows,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });

        let guard = arm(ArmCaptureParams {
            targets: vec![SCHEDULED_TASK_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let accept_err = adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: linux_plan,
                },
                LifecyclePayload {
                    idempotency_key: test_exec_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        1,
                    ),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: test_lock_command(
                            LifecycleOperationKind::AcquireLock,
                            principal.clone(),
                            unit.clone(),
                        ),
                        authorization: Some(test_authorization(
                            principal.clone(),
                            unit.clone(),
                            nonce,
                            FencingToken::initial(),
                        )),
                    }),
                },
            )
            .await
            .expect_err("Linux platform must be refused");

        let scope_err = adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: windows_plan,
                },
                LifecyclePayload {
                    idempotency_key: test_exec_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 2),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: test_lock_command(
                            LifecycleOperationKind::AcquireLock,
                            principal.clone(),
                            unit.clone(),
                        ),
                        authorization: Some(test_authorization(
                            principal.clone(),
                            unit.clone(),
                            nonce,
                            FencingToken::initial(),
                        )),
                    }),
                },
            )
            .await
            .expect_err("SagaFinalizer scope on AcquireLock must be refused");

        let resume_inspect_err = adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: inspect_plan,
                },
                LifecyclePayload {
                    idempotency_key: test_exec_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        3,
                    ),
                    envelope: LifecycleInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect_err("ResumeByKey on InspectLock must be refused");

        let malformed_cmd = wrap_untrusted_lifecycle_command_bytes(
            windows_plan.expected_command_form(),
            vec![0xFF; 4],
        );
        let decode_err = adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: windows_plan,
                },
                LifecyclePayload {
                    idempotency_key: test_exec_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        4,
                    ),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: malformed_cmd,
                        authorization: Some(test_authorization(
                            principal,
                            unit,
                            nonce,
                            FencingToken::initial(),
                        )),
                    }),
                },
            )
            .await
            .expect_err("malformed command bytes must be refused");

        let captured = guard.finish();

        // Assert
        assert_eq!(accept_err.disposition(), LifecycleDisposition::ValueRefusal);
        assert_eq!(
            accept_err.refusal_detail(),
            Some(&LifecycleRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Command,
            })
        );
        assert!(accept_err.into_unconsumed_authorization().is_some());

        assert_eq!(scope_err.disposition(), LifecycleDisposition::ValueRefusal);
        assert_eq!(
            scope_err
                .downcast_member_source::<ScheduledTaskLifecycleError>()
                .and_then(ScheduledTaskLifecycleError::supervisor_failure_kind),
            Some(ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected)
        );
        assert!(scope_err.into_unconsumed_authorization().is_some());

        assert_eq!(
            resume_inspect_err.disposition(),
            LifecycleDisposition::ValueRefusal
        );
        assert!(resume_inspect_err.into_unconsumed_authorization().is_none());

        assert_eq!(decode_err.disposition(), LifecycleDisposition::ValueRefusal);
        assert_eq!(
            decode_err
                .downcast_member_source::<ScheduledTaskLifecycleError>()
                .and_then(ScheduledTaskLifecycleError::supervisor_failure_kind),
            Some(ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected)
        );
        assert!(decode_err.into_unconsumed_authorization().is_some());

        assert_eq!(captured.spans.len(), 4);
        assert_eq!(captured.events.len(), 4);
        for event in &captured.events {
            assert_eq!(event.field("outcome"), Some("err"));
            assert!(event.field("duration_millis").is_none());
            assert!(event.field("duration_micros").is_none());
            let debug_event = format!("{event:?}");
            assert!(!debug_event.contains("NONCE_SECRET_MUST_NOT_LEAK"));
        }
    });
}
