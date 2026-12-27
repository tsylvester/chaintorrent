//! Unit tests for `ICredentialStorePort::invoke` covering pre-dispatch refusal, `LoadWrappingKey`, `AdapterManagedLease` replay/error/mutation/settle, retry/deadline telemetry, and secret redaction.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use credential_store_port::declaration::{
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use credential_store_port::error::CredentialStoreDisposition;
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    ICredentialStorePort,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{LinuxSecretServiceBackendFailureKind, LinuxSecretServiceError};
use crate::settings::{
    LinuxSecretServiceSettingsConstructorParamsOverrides, build_linux_secret_service_settings,
};

use super::backend::InjectedBackendFault;
use super::test::{
    make_principal, make_slot_id, make_stage_key, make_store_deps_and_sub, run_async_test,
};
use super::{
    ADAPTER_TRACING_TARGET, LinuxSecretServiceAdapterConstructorParamsOverrides,
    build_linux_secret_service_adapter,
};

pub(super) fn make_wrapping_key_256(bytes: &[u8; 32]) -> SingleUseWrapper {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                secret_bytes: bytes.to_vec(),
            })
            .expect("valid 256-bit secret"),
        ),
    })
    .expect("valid single-use wrapping key")
}

pub(super) fn store_plan(
    principal: protocol_products::deployment_identity::PrincipalId,
    slot_id: credential_store_port::declaration::WrappingKeySlotId,
) -> CredentialStoreStagePlanParams {
    CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
        holder_principal: principal,
        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
            saga_wiring_present: true,
        },
        admits_crash_repetition: false,
    })
    .expect("valid store plan")
}

fn finalize_plan(
    principal: protocol_products::deployment_identity::PrincipalId,
    slot_id: credential_store_port::declaration::WrappingKeySlotId,
) -> CredentialStoreStagePlanParams {
    CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
        holder_principal: principal,
        execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        operation_input: CredentialStoreOperationPlanInput::FinalizeWrappingKey {
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
        },
        admits_crash_repetition: false,
    })
    .expect("valid finalize plan")
}

fn load_plan(
    principal: protocol_products::deployment_identity::PrincipalId,
    slot_id: credential_store_port::declaration::WrappingKeySlotId,
) -> CredentialStoreStagePlanParams {
    CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
        holder_principal: principal,
        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        operation_input: CredentialStoreOperationPlanInput::LoadWrappingKey {
            target_slot_id: slot_id,
            expected_width: WrappingKeyWidthClass::Bits256,
        },
        admits_crash_repetition: false,
    })
    .expect("valid load plan")
}

/// Covers: IW-04, CR-07, XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-PRE-DISPATCH-ACCEPTANCE-OR-ENVELOPE-REFUSED
/// Contract: invoke refuses mismatched execution scopes, ResumeByKey on LoadWrappingKey, and unauthorized principals before consuming SingleUseWrapper, returning it intact by move and emitting secret-free error telemetry.
/// Arrange: built adapter, marker 256-bit SingleUseWrapper, and an unauthorized holder principal with telemetry capture armed.
/// Act: invoke StoreWrappingKey for an unauthorized principal.
/// Assert: returns Err(ValueRefusal), recovers the exact SingleUseWrapper bytes intact, and telemetry omits secret marker bytes while recording span "credential_store.invoke" and outcome="err".
#[test]
fn invoke_refuses_pre_dispatch_and_recovers_single_use_wrapping_key() {
    run_async_test(false, async {
        // Arrange
        let (_sub, deps) = make_store_deps_and_sub();
        let adapter = build_linux_secret_service_adapter(deps, Default::default());
        let unauthorized = make_principal(0x88);
        let marker = *b"LSS_PRE_DISPATCH_SECRET_KEY_0001";
        let key = make_wrapping_key_256(&marker);
        let guard = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan(unauthorized.clone(), make_slot_id(0x11)),
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x01,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: unauthorized,
                            single_use_wrapping_key: Some(key),
                        },
                    )),
                },
            )
            .await
            .unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(err.disposition(), CredentialStoreDisposition::ValueRefusal);
        assert!(!format!("{err}").contains("LSS_PRE_DISPATCH_SECRET_KEY_0001"));
        assert!(!format!("{err:?}").contains("LSS_PRE_DISPATCH_SECRET_KEY_0001"));
        let recovered = err.into_unconsumed_inputs();
        assert_eq!(
            recovered
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(marker.as_slice())
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "credential_store.invoke")
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("err"))
        );
        assert!(captured.events.iter().all(|e| {
            e.fields
                .values()
                .all(|v| !v.contains("LSS_PRE_DISPATCH_SECRET_KEY_0001"))
        }));
    });
} // invoke_refuses_pre_dispatch_and_recovers_single_use_wrapping_key

/// Covers: IW-04, CR-07, XA-03@v2, RO-04, RO-05@v2, BRANCH-INVOKE-IRREVERSIBLE-SUCCESS, BRANCH-INVOKE-IDEMPOTENCY-SETTLED-REPLAY, BRANCH-INVOKE-LOAD-WRAPPING-KEY-SUCCESS
/// Contract: StoreWrappingKey -> settled replay -> FinalizeWrappingKey -> LoadWrappingKey succeeds, returns CustodyProtected SecretWrapper matching stored bytes, and emits secret-free spans and events with zero measured durations.
/// Arrange: built adapter, authorized principal, slot 0x21, and marker 256-bit wrapping key with telemetry capture armed.
/// Act: invoke StoreWrappingKey (Fresh), replay StoreWrappingKey (ResumeByKey), invoke FinalizeWrappingKey, then invoke LoadWrappingKey.
/// Assert: all four calls succeed, replay reuses the settled fencing token without mutating state, LoadWrappingKey returns CustodyProtected matching marker bytes, and telemetry emits spans/events with zero secret bytes and zero duration fields.
#[test]
fn invoke_store_replay_finalize_and_load_round_trip_with_telemetry() {
    run_async_test(false, async {
        // Arrange
        let (_sub, deps) = make_store_deps_and_sub();
        let adapter = build_linux_secret_service_adapter(deps, Default::default());
        let principal = adapter
            .declaration()
            .holder_scope()
            .authorized_principals()
            .iter()
            .next()
            .expect("authorized principal")
            .clone();
        let slot_id = make_slot_id(0x21);
        let marker = *b"LSS_ROUND_TRIP_SECRET_KEY_000001";
        let store_key = make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x11);
        let guard = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let stored = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan(principal.clone(), slot_id),
                },
                CredentialStorePortPayload {
                    idempotency_key: store_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(make_wrapping_key_256(&marker)),
                        },
                    )),
                },
            )
            .await
            .expect("store must succeed");

        let replayed = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan(principal.clone(), slot_id),
                },
                CredentialStorePortPayload {
                    idempotency_key: store_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect("settled replay must succeed");

        let finalized = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: finalize_plan(principal.clone(), slot_id),
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::SagaFinalizer,
                        0x12,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await
            .expect("finalize must succeed");

        let loaded = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan(principal.clone(), slot_id),
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x13,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await
            .expect("load must succeed");
        let captured = guard.finish();

        // Assert
        assert_eq!(
            stored.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::Provisional
        );
        assert_eq!(
            replayed.slot_receipt().settled_fencing_token(),
            stored.slot_receipt().settled_fencing_token()
        );
        assert_eq!(
            finalized.slot_receipt().resulting_slot_state(),
            WrappingKeySlotLifecycleState::Active
        );
        let loaded_secret = loaded
            .loaded_wrapping_key()
            .expect("LoadWrappingKey must return Some(SecretWrapper)");
        assert_eq!(
            loaded_secret.form_descriptor().custody_class(),
            SecretCustodyClass::CustodyProtected
        );
        assert_eq!(loaded_secret.expose_secret_bytes(), marker.as_slice());
        assert_eq!(captured.spans.len(), 4);
        assert!(
            captured
                .events
                .iter()
                .filter(|e| e.field("outcome") == Some("ok"))
                .count()
                >= 4
        );
        assert!(captured.events.iter().all(|e| {
            !e.fields
                .keys()
                .any(|k| k.contains("duration") || k.contains("elapsed"))
                && e.fields
                    .values()
                    .all(|v| !v.contains("LSS_ROUND_TRIP_SECRET_KEY_000001"))
        }));
    });
} // invoke_store_replay_finalize_and_load_round_trip_with_telemetry

/// Covers: XA-04@v2, RO-05@v2, BRANCH-INVOKE-LOAD-WRAPPING-KEY-FAILURE
/// Contract: LoadWrappingKey returns SlotNotFound on absent slot, SlotLifecycleViolation on non-Active slot, and DeadlineExceeded naming call_deadline_millis on timeout.
/// Arrange: paused Tokio runtime, adapter with call_deadline_millis=100, absent slot 0x31, and injected 500ms delay fault.
/// Act: invoke LoadWrappingKey on absent slot, then with injected timeout fault.
/// Assert: first call fails with PreEffectFailure(SlotNotFound); second call fails with PreEffectFailure(DeadlineExceeded) and emits call_deadline_millis event.
#[test]
fn invoke_load_wrapping_key_handles_absent_slot_and_deadline_failure() {
    run_async_test(true, async {
        // Arrange
        let (_sub, deps) = make_store_deps_and_sub();
        let settings = build_linux_secret_service_settings(
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(100),
                max_retry_attempts: Some(0),
                ..Default::default()
            },
        );
        let adapter = build_linux_secret_service_adapter(
            deps,
            LinuxSecretServiceAdapterConstructorParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            },
        );
        let principal = adapter
            .declaration()
            .holder_scope()
            .authorized_principals()
            .iter()
            .next()
            .expect("authorized principal")
            .clone();

        // Act
        let absent_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan(principal.clone(), make_slot_id(0x31)),
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x31,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await
            .unwrap_err();

        adapter
            .backend
            .push_test_fault(InjectedBackendFault::Delay(Duration::from_millis(500)));
        let guard = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 32,
        });
        let timeout_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: load_plan(principal.clone(), make_slot_id(0x31)),
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x32,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: None,
                        },
                    )),
                },
            )
            .await
            .unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(
            absent_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        assert_eq!(
            absent_err
                .member_source_as::<LinuxSecretServiceError>()
                .and_then(LinuxSecretServiceError::backend_failure_detail)
                .map(|d| d.failure_kind),
            Some(LinuxSecretServiceBackendFailureKind::SlotNotFound)
        );
        assert_eq!(
            timeout_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        assert_eq!(
            timeout_err
                .member_source_as::<LinuxSecretServiceError>()
                .and_then(LinuxSecretServiceError::backend_failure_detail)
                .map(|d| d.failure_kind),
            Some(LinuxSecretServiceBackendFailureKind::DeadlineExceeded)
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("setting") == Some("call_deadline_millis"))
        );
    });
} // invoke_load_wrapping_key_handles_absent_slot_and_deadline_failure
