//! Unit tests for [`super`] covering transient retry recovery, retry exhaustion/unadmitted classes, deadline expiration, cancellation safety, and `telemetry_capture::capture` instrumentation assertions.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsIdentifier, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams, PlatformPathsTransientFailureClass,
    PrincipalPermissionScope,
};
use platform_paths_port::error::{
    PlatformPathsDisposition, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
};
use platform_paths_port::port::{
    HostTargetProductConstructorParamsOverrides, HostTargetView, IPlatformPathsPort,
    PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope, PlatformPathsPortParams,
    PlatformPathsPortPayload, build_host_target_product,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{WindowsKnownFolderKind, WindowsPlatformPathsError};
use crate::settings::{
    WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsPlatformPathsSettings,
    WindowsPlatformPathsSettingsConstructorParams,
};

use super::{
    DeterministicWindowsAdapterParamsOverrides, WINDOWS_PLATFORM_PATHS_DISCOVER_SPAN_NAME,
    WINDOWS_PLATFORM_PATHS_TRACING_TARGET, WindowsKnownFolderLookupOutcome,
    WindowsPlatformPathsAdapter, build_deterministic_windows_adapter_params,
};

fn retry_settings(
    deadline_millis: u64,
    max_retry_attempts: u8,
    retry_base_backoff_millis: u64,
    retryable: BTreeSet<PlatformPathsTransientFailureClass>,
) -> WindowsPlatformPathsSettings {
    WindowsPlatformPathsSettings::try_new(WindowsPlatformPathsSettingsConstructorParams {
        schema_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
        max_path_bytes: 512,
        call_bounds: PlatformPathsCallBoundsConstructorParams {
            deadline_millis,
            max_retry_attempts,
            retry_base_backoff_millis,
            retryable_transient_failures: retryable,
        },
        store_root_overrides: BTreeMap::new(),
    })
    .unwrap_or_else(|err| panic!("valid retry settings: {err}"))
}

fn default_windows_request() -> (PlatformPathsPortParams, PlatformPathsPortPayload) {
    let plan = PlatformPathsPlanParameters::try_new(PlatformPathsPlanParametersConstructorParams {
        target_path_syntax: PathSyntaxKind::WindowsAbsolute,
        target_architecture: HostArchitectureIdentifier::X86_64,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        max_path_bytes: 512,
    })
    .unwrap_or_else(|err| panic!("valid plan: {err}"));
    let holder_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0xAB_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .unwrap_or_else(|err| panic!("valid principal: {err}"));
    let host_target = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        view: Some(HostTargetView {
            path_syntax: PathSyntaxKind::WindowsAbsolute,
            architecture: HostArchitectureIdentifier::X86_64,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        }),
        ..Default::default()
    });
    let execution_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    (
        PlatformPathsPortParams {
            plan_parameters: plan,
        },
        PlatformPathsPortPayload {
            execution_key,
            envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
                holder_principal,
                host_target,
            }),
        },
    )
}

fn run_paused<F: std::future::Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap_or_else(|err| panic!("current_thread tokio runtime: {err}"));
    runtime.block_on(future)
}

/// Covers: SI-03, SI-05, ST-02, RO-04, RO-05@v2, BRANCH-DISCOVER-TRANSIENT-RETRY-AND-RECOVERY
/// Contract: discover retries an admitted transient failure with deterministic jittered backoff inside deadline_millis, emits a retry event naming max_retry_attempts and retry_base_backoff_millis plus a secret-free success outcome event inside the discover span (with zero duration fields), and returns Ok(DiscoveredPlatformPaths).
/// Arrange: a deterministic adapter configured with max_retry_attempts = 2, one scripted OsEnvironmentLookupBusy failure followed by healthy LocalAppData resolution, and armed telemetry_capture::capture targeting WINDOWS_PLATFORM_PATHS_TRACING_TARGET.
/// Act: invoke IPlatformPathsPort::discover under paused Tokio time and finish telemetry capture.
/// Assert: discovery returns Ok, one discover span is recorded with enter_count == exit_count and zero raw paths/durations, one retry event names max_retry_attempts and os_environment_lookup_busy, and one success outcome event records outcome = "ok" and store_root_count = 6.
#[test]
fn discover_retries_admitted_transient_failure_and_emits_telemetry() {
    run_paused(async {
        // Arrange
        let settings = retry_settings(
            2_000,
            2,
            25,
            BTreeSet::from([PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy]),
        );
        let adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(settings),
                    scripted_outcomes: Some(vec![
                        WindowsKnownFolderLookupOutcome::TransientFailure {
                            transient_class:
                                PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                            win32_error_code: Some(111),
                        },
                    ]),
                    ..Default::default()
                },
            ),
        );
        let (params, payload) = default_windows_request();
        let guard = arm(ArmCaptureParams {
            targets: vec![String::from(WINDOWS_PLATFORM_PATHS_TRACING_TARGET)],
            max_records: 32,
        });

        // Act
        let result = adapter.discover(params, payload).await;
        let captured = guard.finish();

        // Assert
        assert!(result.is_ok());
        assert_eq!(captured.spans.len(), 1);
        let span = &captured.spans[0];
        assert_eq!(span.name, WINDOWS_PLATFORM_PATHS_DISCOVER_SPAN_NAME);
        assert_eq!(span.field("member"), Some("windows"));
        assert_eq!(span.field("execution_scope"), Some("stage_execution"));
        assert_eq!(
            span.field("principal_form"),
            Some("principal_id_evm_bytes20")
        );
        assert_eq!(span.field("path_syntax"), Some("windows_absolute"));
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
        assert!(span.field("duration_ms").is_none());

        let retry_events: Vec<_> = captured
            .events
            .iter()
            .filter(|event| event.field("setting") == Some("max_retry_attempts"))
            .collect();
        assert_eq!(retry_events.len(), 1);
        assert_eq!(
            retry_events[0].field("transient_class"),
            Some("os_environment_lookup_busy")
        );
        assert_eq!(retry_events[0].parent_span_id, Some(span.id));

        let ok_events: Vec<_> = captured
            .events
            .iter()
            .filter(|event| event.field("outcome") == Some("ok"))
            .collect();
        assert_eq!(ok_events.len(), 1);
        assert_eq!(ok_events[0].field("store_root_count"), Some("6"));
        assert_eq!(ok_events[0].parent_span_id, Some(span.id));
        for event in &captured.events {
            let debug_fields = format!("{:?}", event.fields);
            assert!(!debug_fields.contains(r"C:\Users"));
            assert!(!debug_fields.contains("duration"));
        }
    });
} // discover_retries_admitted_transient_failure_and_emits_telemetry

/// Covers: SI-03, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-TRANSIENT-RETRY-EXHAUSTED-OR-UNADMITTED
/// Contract: discover stops retrying when max_retry_attempts is exhausted or the transient class is unadmitted, emitting a secret-free outcome event and returning TransientOsDiscoveryFailure as the opaque member source.
/// Arrange: one adapter with unadmitted PlatformDirectoryApiTemporarilyUnavailable (only OsEnvironmentLookupBusy admitted), and one adapter with admitted OsEnvironmentLookupBusy failing continuously across max_retry_attempts = 1.
/// Act: invoke IPlatformPathsPort::discover on both adapters under armed telemetry capture.
/// Assert: unadmitted class fails with zero retries; exhausted class emits one retry event then returns PreEffectFailure with downcasted TransientOsDiscoveryFailure and zero unconsumed single-use wrappers.
#[test]
fn discover_stops_on_unadmitted_or_exhausted_transient_failures() {
    run_paused(async {
        // Arrange
        let settings = retry_settings(
            2_000,
            1,
            20,
            BTreeSet::from([PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy]),
        );
        let unadmitted_adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
        build_deterministic_windows_adapter_params(DeterministicWindowsAdapterParamsOverrides {
            settings: Some(settings.clone()),
            local_app_data_outcome: Some(WindowsKnownFolderLookupOutcome::TransientFailure {
                transient_class:
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                win32_error_code: Some(1722),
            }),
            ..Default::default()
        }),
    );
        let exhausted_adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(settings),
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::TransientFailure {
                            transient_class:
                                PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                            win32_error_code: Some(170),
                        },
                    ),
                    ..Default::default()
                },
            ),
        );
        let (params_a, payload_a) = default_windows_request();
        let (params_b, payload_b) = default_windows_request();

        // Act
        let guard_a = arm(ArmCaptureParams {
            targets: vec![String::from(WINDOWS_PLATFORM_PATHS_TRACING_TARGET)],
            max_records: 32,
        });
        let err_a = unadmitted_adapter
            .discover(params_a, payload_a)
            .await
            .expect_err("unadmitted transient class must fail immediately");
        let captured_a = guard_a.finish();

        let guard_b = arm(ArmCaptureParams {
            targets: vec![String::from(WINDOWS_PLATFORM_PATHS_TRACING_TARGET)],
            max_records: 32,
        });
        let err_b = exhausted_adapter
            .discover(params_b, payload_b)
            .await
            .expect_err("exhausted transient retries must fail closed");
        let captured_b = guard_b.finish();

        // Assert
        assert_eq!(
            captured_a
                .events
                .iter()
                .filter(|e| e.field("setting") == Some("max_retry_attempts"))
                .count(),
            0
        );
        assert_eq!(
            err_a.disposition(),
            PlatformPathsDisposition::PreEffectFailure
        );
        assert_eq!(
            err_a.downcast_member_source::<WindowsPlatformPathsError>(),
            Some(&WindowsPlatformPathsError::TransientOsDiscoveryFailure {
                transient_class:
                    PlatformPathsTransientFailureClass::PlatformDirectoryApiTemporarilyUnavailable,
                folder: WindowsKnownFolderKind::LocalAppData,
                store_root: None,
                win32_error_code: Some(1722),
            })
        );

        assert_eq!(
            captured_b
                .events
                .iter()
                .filter(|e| e.field("setting") == Some("max_retry_attempts"))
                .count(),
            1
        );
        assert_eq!(
            err_b.disposition(),
            PlatformPathsDisposition::PreEffectFailure
        );
        assert_eq!(
            err_b.context().member,
            Some(PlatformPathsIdentifier::Windows)
        );
        assert_eq!(
            err_b.context().failed_capability,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
        );
        assert_eq!(
            err_b.context().recovery_action,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
        );
        assert_eq!(
            err_b.downcast_member_source::<WindowsPlatformPathsError>(),
            Some(&WindowsPlatformPathsError::TransientOsDiscoveryFailure {
                transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                folder: WindowsKnownFolderKind::LocalAppData,
                store_root: None,
                win32_error_code: Some(170),
            })
        );
        assert_eq!(err_b.unconsumed_single_use_count(), 0);
    });
} // discover_stops_on_unadmitted_or_exhausted_transient_failures

/// Covers: SI-03, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-DEADLINE-EXCEEDED
/// Contract: discover cancels pending KnownFolders lookups when call_bounds.deadline_millis() elapses, emits a deadline event naming setting = "deadline_millis" plus an error outcome event inside the discover span, and returns DiscoveryDeadlineExceeded as the opaque member source.
/// Arrange: an adapter with deadline_millis = 50 and PendingUntilCancelled lookup outcome, under armed telemetry_capture::capture and paused Tokio time.
/// Act: invoke IPlatformPathsPort::discover and also verify dropping a pending future cleanly exits its span.
/// Assert: deadline path returns PreEffectFailure with DiscoveryDeadlineExceeded { deadline_millis: 50, store_root: None }, records setting = "deadline_millis", and dropping a cancelled future leaves enter_count == exit_count.
#[test]
fn discover_enforces_deadline_and_cancellation_safety() {
    run_paused(async {
        // Arrange
        let settings = retry_settings(50, 0, 0, BTreeSet::new());
        let adapter = WindowsPlatformPathsAdapter::from_deterministic_fixture(
            build_deterministic_windows_adapter_params(
                DeterministicWindowsAdapterParamsOverrides {
                    settings: Some(settings),
                    local_app_data_outcome: Some(
                        WindowsKnownFolderLookupOutcome::PendingUntilCancelled,
                    ),
                    ..Default::default()
                },
            ),
        );
        let (params, payload) = default_windows_request();
        let guard = arm(ArmCaptureParams {
            targets: vec![String::from(WINDOWS_PLATFORM_PATHS_TRACING_TARGET)],
            max_records: 32,
        });

        // Act
        let err = adapter
            .discover(params, payload)
            .await
            .expect_err("pending lookup past deadline_millis must fail");
        let captured = guard.finish();

        // Also test explicit drop cancellation safety
        let (cancel_params, cancel_payload) = default_windows_request();
        let cancel_guard = arm(ArmCaptureParams {
            targets: vec![String::from(WINDOWS_PLATFORM_PATHS_TRACING_TARGET)],
            max_records: 16,
        });
        {
            let mut fut = adapter.discover(cancel_params, cancel_payload);
            let poll_result = futures_poll_once(&mut fut);
            assert!(poll_result.is_pending());
        }
        let cancel_captured = cancel_guard.finish();

        // Assert
        assert_eq!(
            err.disposition(),
            PlatformPathsDisposition::PreEffectFailure
        );
        assert_eq!(
            err.context().failed_capability,
            PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
        );
        assert_eq!(
            err.context().recovery_action,
            PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
        );
        assert_eq!(
            err.downcast_member_source::<WindowsPlatformPathsError>(),
            Some(&WindowsPlatformPathsError::DiscoveryDeadlineExceeded {
                deadline_millis: 50,
                store_root: None,
            })
        );
        assert!(
            captured
                .events
                .iter()
                .any(|event| event.field("setting") == Some("deadline_millis"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|event| event.field("error_kind") == Some("discovery_deadline_exceeded"))
        );
        assert_eq!(cancel_captured.spans.len(), 1);
        assert_eq!(
            cancel_captured.spans[0].enter_count,
            cancel_captured.spans[0].exit_count
        );
    });
} // discover_enforces_deadline_and_cancellation_safety

fn futures_poll_once<F: std::future::Future + Unpin>(fut: &mut F) -> std::task::Poll<F::Output> {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    std::pin::Pin::new(fut).poll(&mut cx)
}
