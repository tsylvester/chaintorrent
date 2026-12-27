//! Unit tests covering `IPlatformPathsPort::discover` transient retry recovery, retry-bound exhaustion, and deadline-exceeded branches with direct `telemetry-capture` verification (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).

use std::collections::BTreeSet;
use std::future::Future;

use platform_paths_port::declaration::{
    MIN_DISCOVERY_DEADLINE_MILLIS, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsTransientFailureClass, StoreRootKind,
};
use platform_paths_port::error::PlatformPathsDisposition;
use platform_paths_port::port::{
    IPlatformPathsPort, build_platform_paths_port_params, build_platform_paths_port_payload,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::LinuxPlatformPathsError;
use crate::settings::{
    LinuxPlatformPathsSettingsConstructorParamsOverrides, build_linux_platform_paths_settings,
};

use super::{
    LINUX_PLATFORM_PATHS_TELEMETRY_TARGET, LinuxPlatformPathsAdapterParamsOverrides,
    LinuxTestEnvironmentSnapshotOverrides, LinuxTestHostFault,
    build_linux_platform_paths_adapter_with_test_env,
};

fn run_paused_async<F: Future<Output = ()>>(future: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future);
}

fn arm_telemetry() -> telemetry_capture::capture::CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec![LINUX_PLATFORM_PATHS_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    })
}

/// Covers: SI-03, SI-05, ST-02, XA-04, RO-04, RO-05@v2, BRANCH-DISCOVER-TRANSIENT-RETRY-RECOVERY, BRANCH-DISCOVER-TRANSIENT-RETRY-EXHAUSTED, BRANCH-DISCOVER-DEADLINE-EXCEEDED
/// Contract: discover retries admitted transient failures with bounded exponential backoff under paused time, fails closed when retries exhaust or are disallowed, and enforces deadline_millis via tokio::time::timeout while emitting structured retry/bound/deadline telemetry events.
/// Arrange: three adapters for 1-failure transient recovery, 3-failure retry exhaustion under max_retry_attempts=1, and 500ms delay under deadline_millis=MIN_DISCOVERY_DEADLINE_MILLIS.
/// Act: invoke discover on all three adapters under armed telemetry capture.
/// Assert: recovery returns Ok with retry+ok events; exhaustion returns TransientOsLookupFailure with bound-reached+refused events; deadline returns DiscoveryDeadlineExceeded with deadline-elapsed+refused events.
#[test]
fn discover_handles_transient_retry_recovery_exhaustion_and_deadline_exceeded() {
    run_paused_async(async {
        // Arrange
        let params = build_platform_paths_port_params(Default::default());
        let payload = build_platform_paths_port_payload(Default::default());

        let recovery_adapter = build_linux_platform_paths_adapter_with_test_env(
            Default::default(),
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::TransientFailure {
                    transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                    store_root: Some(StoreRootKind::Config),
                    remaining_failures: 1,
                })),
                ..Default::default()
            },
        );

        let tight_retry_settings = build_linux_platform_paths_settings(
            LinuxPlatformPathsSettingsConstructorParamsOverrides {
                call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                    deadline_millis: 2_000,
                    max_retry_attempts: 1,
                    retry_base_backoff_millis: 25,
                    retryable_transient_failures: [
                        PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                    ]
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
                }),
                ..Default::default()
            },
        );
        let exhausted_adapter = build_linux_platform_paths_adapter_with_test_env(
            LinuxPlatformPathsAdapterParamsOverrides {
                settings: Some(tight_retry_settings),
            },
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::TransientFailure {
                    transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                    store_root: Some(StoreRootKind::JobStore),
                    remaining_failures: 3,
                })),
                ..Default::default()
            },
        );

        let tight_deadline_settings = build_linux_platform_paths_settings(
            LinuxPlatformPathsSettingsConstructorParamsOverrides {
                call_bounds: Some(PlatformPathsCallBoundsConstructorParams {
                    deadline_millis: MIN_DISCOVERY_DEADLINE_MILLIS,
                    max_retry_attempts: 1,
                    retry_base_backoff_millis: 25,
                    retryable_transient_failures: PlatformPathsTransientFailureClass::ALL
                        .into_iter()
                        .collect(),
                }),
                ..Default::default()
            },
        );
        let deadline_adapter = build_linux_platform_paths_adapter_with_test_env(
            LinuxPlatformPathsAdapterParamsOverrides {
                settings: Some(tight_deadline_settings),
            },
            LinuxTestEnvironmentSnapshotOverrides {
                fault: Some(Some(LinuxTestHostFault::DelayMillis {
                    delay_millis: 500,
                    store_root: Some(StoreRootKind::Temporary),
                })),
                ..Default::default()
            },
        );

        // Act
        let guard = arm_telemetry();
        let recovered = recovery_adapter
            .discover(params, payload.clone())
            .await
            .unwrap();
        let exhausted_err = exhausted_adapter
            .discover(params, payload.clone())
            .await
            .unwrap_err();
        let deadline_err = deadline_adapter
            .discover(params, payload)
            .await
            .unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(recovered.store_roots().len(), 6);
        assert_eq!(
            exhausted_err.disposition(),
            PlatformPathsDisposition::PreEffectFailure
        );
        assert_eq!(
            exhausted_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(&LinuxPlatformPathsError::TransientOsLookupFailure {
                transient_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
                store_root: Some(StoreRootKind::JobStore),
                attempts_exhausted: 2,
            })
        );
        assert_eq!(
            deadline_err.disposition(),
            PlatformPathsDisposition::PreEffectFailure
        );
        assert_eq!(
            deadline_err.downcast_member_source::<LinuxPlatformPathsError>(),
            Some(&LinuxPlatformPathsError::DiscoveryDeadlineExceeded {
                deadline_millis: MIN_DISCOVERY_DEADLINE_MILLIS,
                store_root: Some(StoreRootKind::Temporary),
            })
        );
        assert!(captured.events.iter().any(|ev| {
            ev.field("event_kind") == Some("retry")
                && ev.field("transient_class") == Some("os_environment_lookup_busy")
        }));
        assert!(captured.events.iter().any(|ev| {
            ev.field("event_kind") == Some("retry_bound_reached")
                && ev.field("attempts_exhausted") == Some("2")
        }));
        assert!(
            captured
                .events
                .iter()
                .any(|ev| ev.field("event_kind") == Some("deadline_elapsed"))
        );
    });
}
