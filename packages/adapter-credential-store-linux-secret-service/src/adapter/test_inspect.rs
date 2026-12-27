//! Unit tests for `ICredentialStorePort::inspect_slot` authorization, retry/deadline handling, and secret-free telemetry.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use credential_store_port::declaration::{CredentialStoreOperationKind, WrappingKeyWidthClass};
use credential_store_port::error::CredentialStoreDisposition;
use credential_store_port::port::{
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload,
    CredentialStoreSlotObservation, CredentialStoreSlotPresence, ICredentialStorePort,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::MEMBER_IDENTIFIER;
use crate::error::{
    LinuxSecretServiceBackendFailureKind, LinuxSecretServiceError, LinuxSecretServiceErrorKind,
};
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

/// Covers: IW-04, RO-04, RO-05@v2, BRANCH-INSPECT-SLOT-UNAUTHORIZED-PRINCIPAL
/// Contract: inspect_slot refuses principals outside the adapter's holder scope with ValueRefusal + HolderPrincipalUnauthorized and emits span and error event.
/// Arrange: a built adapter authorizing principal 0x11 and an inspect_slot request for unauthorized principal 0x99 with telemetry capture armed.
/// Act: invoke inspect_slot for principal 0x99.
/// Assert: returns Err(ValueRefusal) downcasting to LinuxSecretServiceError(HolderPrincipalUnauthorized), span "credential_store.inspect_slot" recorded, and outcome="err" event recorded with zero duration fields.
#[test]
fn inspect_slot_refuses_unauthorized_principal_with_telemetry() {
    run_async_test(false, async {
        // Arrange
        let (_sub, deps) = make_store_deps_and_sub();
        let adapter = build_linux_secret_service_adapter(deps, Default::default());
        let guard = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let err = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: make_principal(0x99),
                    target_slot_id: make_slot_id(0x41),
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x10,
                    ),
                    fencing_token: FencingToken::initial(),
                },
            )
            .await
            .unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(err.disposition(), CredentialStoreDisposition::ValueRefusal);
        assert_eq!(err.member_identifier(), Some(MEMBER_IDENTIFIER));
        let member_err = err
            .member_source_as::<LinuxSecretServiceError>()
            .expect("opaque member source must downcast to LinuxSecretServiceError");
        assert_eq!(
            member_err.error_kind(),
            LinuxSecretServiceErrorKind::HolderPrincipalUnauthorized
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "credential_store.inspect_slot")
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("err"))
        );
        assert!(captured.events.iter().all(|e| {
            !e.fields
                .keys()
                .any(|k| k.contains("duration") || k.contains("elapsed"))
        }));
    });
} // inspect_slot_refuses_unauthorized_principal_with_telemetry

/// Covers: XA-04@v2, RO-04, RO-05@v2, BRANCH-INSPECT-SLOT-BACKEND-OR-DEADLINE-FAILURE, BRANCH-INSPECT-SLOT-SUCCESS
/// Contract: inspect_slot retries transient backend faults naming max_retry_attempts/retry_backoff_millis, succeeds on Absent slot without reading secrets, and reports DeadlineExceeded naming call_deadline_millis on timeout.
/// Arrange: paused Tokio runtime, adapter with max_retry_attempts=1, retry_backoff_millis=25, call_deadline_millis=100; inject 1 transient fault then a 500ms delay fault.
/// Act: call inspect_slot twice under armed telemetry capture.
/// Assert: first call retries once and returns Ok(Absent) with retry + outcome="ok" events; second call fails with PreEffectFailure(DeadlineExceeded) and emits call_deadline_millis + outcome="err" events.
#[test]
fn inspect_slot_handles_retry_success_and_deadline_failure() {
    run_async_test(true, async {
        // Arrange
        let (_sub, deps) = make_store_deps_and_sub();
        let settings = build_linux_secret_service_settings(
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(100),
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
        let authorized = adapter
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
        let guard_ok = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 32,
        });

        // Act
        let inspection = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: authorized.clone(),
                    target_slot_id: make_slot_id(0x52),
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x20,
                    ),
                    fencing_token: FencingToken::initial(),
                },
            )
            .await
            .expect("inspect_slot should succeed after 1 transient retry");
        let captured_ok = guard_ok.finish();

        adapter
            .backend
            .push_test_fault(InjectedBackendFault::Delay(Duration::from_millis(500)));
        let guard_timeout = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 32,
        });
        let timeout_err = adapter
            .inspect_slot(
                CredentialStoreSlotInspectParams {
                    holder_principal: authorized,
                    target_slot_id: make_slot_id(0x52),
                    expected_width: WrappingKeyWidthClass::Bits256,
                },
                CredentialStoreSlotInspectPayload {
                    idempotency_key: make_stage_key(
                        ExecutionIdempotencyScopeKind::StageExecution,
                        0x21,
                    ),
                    fencing_token: FencingToken::initial(),
                },
            )
            .await
            .unwrap_err();
        let captured_timeout = guard_timeout.finish();

        // Assert
        assert_eq!(inspection.presence(), CredentialStoreSlotPresence::Absent);
        assert_eq!(
            inspection.observation(),
            CredentialStoreSlotObservation::Absent
        );
        assert!(captured_ok.events.iter().any(|e| {
            e.field("setting") == Some("max_retry_attempts")
                && e.field("backoff_setting") == Some("retry_backoff_millis")
        }));
        assert!(captured_ok.events.iter().any(|e| {
            e.field("outcome") == Some("ok") && e.field("slot_presence") == Some("absent")
        }));

        assert_eq!(
            timeout_err.disposition(),
            CredentialStoreDisposition::PreEffectFailure
        );
        let member_err = timeout_err
            .member_source_as::<LinuxSecretServiceError>()
            .expect("downcast to LinuxSecretServiceError");
        assert_eq!(
            member_err.backend_failure_detail().map(|d| d.failure_kind),
            Some(LinuxSecretServiceBackendFailureKind::DeadlineExceeded)
        );
        assert!(
            captured_timeout
                .events
                .iter()
                .any(|e| e.field("setting") == Some("call_deadline_millis"))
        );
        assert!(
            captured_timeout
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("err"))
        );
        let _ = CredentialStoreOperationKind::LoadWrappingKey;
    });
} // inspect_slot_handles_retry_success_and_deadline_failure
