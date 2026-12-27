//! Unit tests for `ICredentialStorePort::invoke` error paths: idempotency mismatch, slot-lifecycle refusal, transient retry exhaustion, and inner `SettleStageOutcome` error preservation.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use credential_store_port::declaration::CredentialStoreOperationKind;
use credential_store_port::error::{CredentialStoreDisposition, CredentialStoreRefusalDetail};
use credential_store_port::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    ICredentialStorePort,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition, PostCustodyMemberErrorParams,
    SampleIdempotencyMemberError,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};
use idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::MEMBER_IDENTIFIER;
use crate::error::{
    LinuxSecretServiceBackendFailureKind, LinuxSecretServiceError, LinuxSecretServiceErrorKind,
};
use crate::settings::{
    LinuxSecretServiceSettingsConstructorParamsOverrides, build_linux_secret_service_settings,
};

use super::backend::InjectedBackendFault;
use super::test::{make_slot_id, make_stage_key, make_store_deps_and_sub, run_async_test};
use super::test_invoke::{make_wrapping_key_256, store_plan};
use super::{
    ADAPTER_TRACING_TARGET, LinuxSecretServiceAdapterConstructorParamsOverrides,
    build_linux_secret_service_adapter,
};

/// Covers: IW-04, XA-03@v2, XA-04@v2, CR-07, BRANCH-INVOKE-IDEMPOTENCY-ACQUIRE-OR-RESUME-ERROR, BRANCH-INVOKE-IRREVERSIBLE-MUTATION-SLOT-OR-FENCE-REFUSED
/// Contract: reusing a stage key with different payload maps to KeyPayloadMismatch with single-use key recovery, and CallerFencedLease on an occupied slot refuses mutation without overwriting active slots.
/// Arrange: built adapter, store slot 0x41 under key 0x41, then invoke same key with different slot 0x42, and invoke CallerFencedLease StoreWrappingKey on already-occupied slot 0x41.
/// Act: execute key-payload-mismatch call and occupied-slot CallerFencedLease call.
/// Assert: first call returns ValueRefusal(KeyPayloadMismatch) recovering SingleUseWrapper intact; second call returns ValueRefusal with LinuxSecretServiceErrorKind::SlotLifecycleViolation recovering SingleUseWrapper intact.
#[test]
fn invoke_maps_idempotency_mismatch_and_refuses_occupied_slot_mutation() {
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
        let slot_a = make_slot_id(0x41);
        let slot_b = make_slot_id(0x42);
        let shared_key = make_stage_key(ExecutionIdempotencyScopeKind::StageExecution, 0x41);
        let _ = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan(principal.clone(), slot_a),
                },
                CredentialStorePortPayload {
                    idempotency_key: shared_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(make_wrapping_key_256(&[0xA1_u8; 32])),
                        },
                    )),
                },
            )
            .await
            .expect("initial store succeeds");

        // Act
        let mismatch_marker = *b"LSS_MISMATCH_RECOVERED_KEY_00001";
        let mismatch_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan(principal.clone(), slot_b),
                },
                CredentialStorePortPayload {
                    idempotency_key: shared_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal.clone(),
                            single_use_wrapping_key: Some(make_wrapping_key_256(&mismatch_marker)),
                        },
                    )),
                },
            )
            .await
            .unwrap_err();

        let occupied_marker = *b"LSS_OCCUPIED_RECOVERED_KEY_00001";
        let occupied_err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan(principal.clone(), slot_a),
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x49,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease {
                        fencing_token: FencingToken::initial(),
                    },
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: Some(make_wrapping_key_256(&occupied_marker)),
                        },
                    )),
                },
            )
            .await
            .unwrap_err();

        // Assert
        assert_eq!(
            mismatch_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            mismatch_err.refusal_detail(),
            Some(&CredentialStoreRefusalDetail::KeyPayloadMismatch)
        );
        assert_eq!(
            mismatch_err
                .into_unconsumed_inputs()
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(mismatch_marker.as_slice())
        );

        assert_eq!(
            occupied_err.disposition(),
            CredentialStoreDisposition::ValueRefusal
        );
        assert_eq!(
            occupied_err
                .member_source_as::<LinuxSecretServiceError>()
                .map(LinuxSecretServiceError::error_kind),
            Some(LinuxSecretServiceErrorKind::SlotLifecycleViolation)
        );
        assert_eq!(
            occupied_err
                .into_unconsumed_inputs()
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(occupied_marker.as_slice())
        );
    });
} // invoke_maps_idempotency_mismatch_and_refuses_occupied_slot_mutation

/// Covers: XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-IRREVERSIBLE-BACKEND-RETRY-DEADLINE-OR-FAILURE
/// Contract: irreversible mutation retries transient backend faults up to max_retry_attempts naming retry settings, and surfaces AmbiguousInFlightFailure on persistent post-custody backend failure.
/// Arrange: paused Tokio runtime, adapter with max_retry_attempts=1, retry_backoff_millis=25, and two injected SessionBusUnavailable faults.
/// Act: invoke StoreWrappingKey under armed telemetry capture.
/// Assert: returns Err(AmbiguousInFlightFailure) downcasting to LinuxSecretServiceError(SessionBusUnavailable) after emitting retry and outcome="err" events.
#[test]
fn invoke_irreversible_backend_retries_and_reports_ambiguous_failure() {
    run_async_test(true, async {
        // Arrange
        let (_sub, deps) = make_store_deps_and_sub();
        let settings = build_linux_secret_service_settings(
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(200),
                max_retry_attempts: Some(1),
                retry_backoff_millis: Some(25),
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
        adapter
            .backend
            .push_test_fault(InjectedBackendFault::Failure(
                LinuxSecretServiceBackendFailureKind::SessionBusUnavailable,
            ));
        adapter
            .backend
            .push_test_fault(InjectedBackendFault::Failure(
                LinuxSecretServiceBackendFailureKind::SessionBusUnavailable,
            ));
        let guard = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan(principal.clone(), make_slot_id(0x51)),
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x51,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: Some(make_wrapping_key_256(&[0x55_u8; 32])),
                        },
                    )),
                },
            )
            .await
            .unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(
            err.disposition(),
            CredentialStoreDisposition::AmbiguousInFlightFailure
        );
        assert_eq!(
            err.member_source_as::<LinuxSecretServiceError>()
                .and_then(LinuxSecretServiceError::backend_failure_detail)
                .map(|d| d.failure_kind),
            Some(LinuxSecretServiceBackendFailureKind::SessionBusUnavailable)
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("setting") == Some("max_retry_attempts"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("err"))
        );
    });
} // invoke_irreversible_backend_retries_and_reports_ambiguous_failure

struct FailOnSettleStorePort {
    inner: IdempotencyStorePortSubstitute,
}

impl IIdempotencyStorePort for FailOnSettleStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        if payload.input_form.operation_kind() == IdempotencyStoreOperationKind::SettleStageOutcome
        {
            let member_id = build_idempotency_store_declaration(Default::default()).identifier();
            return Box::pin(std::future::ready(Err(
                IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                    disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    member_identifier: Some(member_id),
                    source: Box::new(SampleIdempotencyMemberError {
                        code: 1_u32,
                        detail: "synthetic_settle_failure".to_owned(),
                    }),
                }),
            )));
        }
        self.inner.invoke(params, payload)
    }
}

/// Covers: XA-03@v2, XA-04@v2, RO-05@v2, BRANCH-INVOKE-IRREVERSIBLE-SETTLE-STORE-ERROR
/// Contract: when SettleStageOutcome fails after keystore mutation, invoke preserves IdempotencyStoreError unchanged inside LinuxSecretServiceError for Error::source downcasting.
/// Arrange: an IIdempotencyStorePort wrapper that delegates AcquireStageLease and fails SettleStageOutcome with AmbiguousInFlightFailure.
/// Act: invoke StoreWrappingKey under AdapterManagedLease.
/// Assert: returns Err(AmbiguousInFlightFailure) downcasting to LinuxSecretServiceError whose Error::source() downcasts to &IdempotencyStoreError.
#[test]
fn invoke_preserves_inner_idempotency_store_error_on_settle_failure() {
    run_async_test(false, async {
        // Arrange
        let (sub, _) = make_store_deps_and_sub();
        let decl = build_idempotency_store_declaration(Default::default());
        let id = decl.identifier();
        let failing_deps = IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                id,
                IdempotencyStoreRegisteredMember {
                    declaration: decl,
                    port: Arc::new(FailOnSettleStorePort { inner: sub }),
                },
            )]),
        };
        let adapter = build_linux_secret_service_adapter(failing_deps, Default::default());
        let principal = adapter
            .declaration()
            .holder_scope()
            .authorized_principals()
            .iter()
            .next()
            .expect("authorized principal")
            .clone();

        // Act
        let err = adapter
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: store_plan(principal.clone(), make_slot_id(0x61)),
                },
                CredentialStorePortPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x61,
                    ),
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                        CredentialStoreInputParams {
                            holder_principal: principal,
                            single_use_wrapping_key: Some(make_wrapping_key_256(&[0x66_u8; 32])),
                        },
                    )),
                },
            )
            .await
            .unwrap_err();

        // Assert
        assert_eq!(
            err.disposition(),
            CredentialStoreDisposition::AmbiguousInFlightFailure
        );
        assert_eq!(err.member_identifier(), Some(MEMBER_IDENTIFIER));
        let member_err = err
            .member_source_as::<LinuxSecretServiceError>()
            .expect("downcast to LinuxSecretServiceError");
        assert_eq!(
            member_err.error_kind(),
            LinuxSecretServiceErrorKind::InnerIdempotencyStore
        );
        let inner_store_err = member_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
            .expect("Error::source must preserve &IdempotencyStoreError");
        assert_eq!(
            inner_store_err.operation_kind(),
            IdempotencyStoreOperationKind::SettleStageOutcome
        );
        assert_eq!(
            member_err.operation_kind(),
            CredentialStoreOperationKind::StoreWrappingKey
        );
    });
} // invoke_preserves_inner_idempotency_store_error_on_settle_failure
