//! Unit tests for `IDiscoveryPort::invoke` retry-backoff exhaustion, call-deadline expiry,
//! and inner `clock-port` failure propagation on [`TrackerDiscoveryAdapter`]
//! (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::error::Error as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockDisposition, ClockError};
use clock_port::port_substitute::{
    ClockSubstituteFault, ClockSubstituteServiceState, EnqueueSubstituteFaultParams,
};
use discovery_port::error::DiscoveryDisposition;
use discovery_port::port::IDiscoveryPort;
use protocol_products::swarm_locators::SwarmCodecKind;
use tokio::net::TcpListener;

use crate::error::{
    TrackerCallDeadlineErrorParams, TrackerDiscoveryError, TrackerDiscoveryErrorKind,
    TrackerProtocolScheme, TrackerSocketStage, TrackerSocketTransportErrorParams,
};
use crate::settings::{
    TrackerDiscoverySettingField, TrackerDiscoverySettingsOverrides, TrackerEndpointUrl,
    build_tracker_discovery_settings,
};

use super::test::{
    arm_adapter_telemetry, assert_zero_measured_durations, block_on_current_thread,
    build_bt_v1_query, build_clock_for_settings, build_fresh_payload, build_tracker_port_params,
    build_tracker_settings_for_urls,
};
use super::{TrackerDiscoveryAdapterOverrides, build_tracker_discovery_adapter};

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-SOCKET-TRANSPORT-OR-RETRY-EXHAUSTED, BRANCH-INVOKE-CALL-DEADLINE-EXPIRED, BRANCH-INVOKE-CLOCK-READ-OR-WAIT-FAILURE
/// Contract: socket transport faults retry with wait_clock_retry emitting retry_backoff events before failing with SocketTransport; expired call deadlines emit deadline_elapsed and fail with CallDeadlineExceeded; and clock faults preserve inner ClockError unchanged.
/// Boundary: IDiscoveryPort::invoke clock-port and TCP socket fault boundaries.
/// Mocked: closed local TCP port, ClockPortSubstitute with auto_step and SourceUnavailable fault.
/// Arrange: closed ephemeral TCP port for 2-retry adapter, fast-advancing clock for deadline expiry, and fault-injected clock for clock failure.
/// Act: invoke IDiscoveryPort::invoke across all three failure scenarios under armed telemetry_capture::capture.
/// Assert: retry exhaustion emits 2 retry_backoff events and downcasts to SocketTransport; deadline expiry emits deadline_elapsed and downcasts to CallDeadlineExceeded; clock failure downcasts to InnerClockFailure preserving ClockError::source.
#[test]
fn invoke_handles_retry_exhaustion_deadline_expiry_and_clock_failure() {
    block_on_current_thread(async {
        // Arrange: obtain a guaranteed-closed loopback TCP port by binding and dropping immediately
        let closed_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .expect("ephemeral bind");
        let closed_addr = closed_listener.local_addr().expect("local_addr");
        drop(closed_listener);
        let closed_url = format!(
            "http://{}:{}/announce",
            closed_addr.ip(),
            closed_addr.port()
        );

        let retry_settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
            tracker_urls: Some(vec![
                TrackerEndpointUrl::try_from_url(&closed_url, 0).expect("url"),
            ]),
            call_deadline_millis: Some(10_000),
            retry_initial_backoff_millis: Some(100),
            retry_backoff_ceiling_millis: Some(500),
            max_retry_attempts: Some(2),
            ..Default::default()
        });
        let (retry_clock, retry_clock_sub) =
            build_clock_for_settings(&retry_settings, 0, ClockSubstituteServiceState::Operational);
        let retry_adapter = build_tracker_discovery_adapter(
            retry_clock,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(retry_settings),
                clock_identifier: None,
            },
        );
        let (_, query) = build_bt_v1_query(0x41, 0x42, SwarmCodecKind::FieldFrame);
        let params = build_tracker_port_params(16, SwarmCodecKind::FieldFrame);

        // Act 1: retry exhaustion
        let guard = arm_adapter_telemetry(64);
        let retry_err = retry_adapter
            .invoke(params.clone(), build_fresh_payload(query.clone()))
            .await
            .expect_err("closed TCP port exhausts retries");
        let retry_captured = guard.finish();

        // Assert 1
        assert_eq!(
            retry_err.disposition(),
            DiscoveryDisposition::PreEffectFailure
        );
        let retry_inner = retry_err
            .downcast_member_source::<TrackerDiscoveryError>()
            .expect("downcasts to TrackerDiscoveryError");
        assert_eq!(
            retry_inner,
            &TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                scheme: TrackerProtocolScheme::Http,
                stage: TrackerSocketStage::Connect,
                endpoint_index: 0,
            })
        );
        let backoff_events: Vec<_> = retry_captured
            .events
            .iter()
            .filter(|e| e.field("event") == Some("retry_backoff"))
            .collect();
        assert_eq!(backoff_events.len(), 2);
        assert_eq!(
            retry_clock_sub.snapshot().accumulated_retry_wait_millis,
            300
        );
        assert_zero_measured_durations(&retry_captured);

        // Arrange 2: call deadline expired via auto-stepping clock
        let deadline_settings =
            build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
                tracker_urls: Some(vec![
                    TrackerEndpointUrl::try_from_url(&closed_url, 0).expect("url"),
                ]),
                call_deadline_millis: Some(100),
                max_retry_attempts: Some(0),
                ..Default::default()
            });
        let (deadline_clock, _) = build_clock_for_settings(
            &deadline_settings,
            200,
            ClockSubstituteServiceState::Operational,
        );
        let deadline_adapter = build_tracker_discovery_adapter(
            deadline_clock,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(deadline_settings),
                clock_identifier: None,
            },
        );

        // Act 2
        let guard2 = arm_adapter_telemetry(64);
        let deadline_err = deadline_adapter
            .invoke(params.clone(), build_fresh_payload(query.clone()))
            .await
            .expect_err("deadline expired");
        let deadline_captured = guard2.finish();

        // Assert 2
        assert_eq!(
            deadline_err.disposition(),
            DiscoveryDisposition::PreEffectFailure
        );
        let deadline_inner = deadline_err
            .downcast_member_source::<TrackerDiscoveryError>()
            .expect("downcasts to TrackerDiscoveryError");
        assert_eq!(
            deadline_inner,
            &TrackerDiscoveryError::call_deadline_exceeded(TrackerCallDeadlineErrorParams {
                scheme: TrackerProtocolScheme::Http,
                endpoint_index: 0,
                deadline_millis: 100,
            })
        );
        assert!(deadline_captured.events.iter().any(|e| {
            e.field("event") == Some("deadline_elapsed")
                && e.field("setting_field")
                    == Some(TrackerDiscoverySettingField::CallDeadlineMillis.name())
        }));
        assert_zero_measured_durations(&deadline_captured);

        // Arrange 3: clock read failure
        let clock_err_settings = build_tracker_settings_for_urls(vec![closed_url], 0);
        let (fault_clock, fault_sub) = build_clock_for_settings(
            &clock_err_settings,
            0,
            ClockSubstituteServiceState::Operational,
        );
        fault_sub
            .enqueue_fault(EnqueueSubstituteFaultParams {
                fault: ClockSubstituteFault::SourceUnavailable,
            })
            .expect("enqueue fault");
        let fault_adapter = build_tracker_discovery_adapter(
            fault_clock,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(clock_err_settings),
                clock_identifier: None,
            },
        );

        // Act 3
        let clock_err = fault_adapter
            .invoke(params, build_fresh_payload(query))
            .await
            .expect_err("clock failure propagates");

        // Assert 3
        assert_eq!(
            clock_err.disposition(),
            DiscoveryDisposition::PreEffectFailure
        );
        let clock_inner = clock_err
            .downcast_member_source::<TrackerDiscoveryError>()
            .expect("downcasts to TrackerDiscoveryError");
        assert_eq!(
            clock_inner.kind(),
            TrackerDiscoveryErrorKind::InnerClockFailure
        );
        assert_eq!(
            clock_inner.clock_operation(),
            Some(ClockOperationKind::MonotonicSample)
        );
        let preserved_clock = clock_inner
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .expect("preserves inner ClockError via Error::source");
        assert_eq!(
            preserved_clock.disposition(),
            ClockDisposition::PreEffectFailure
        );
    });
} // invoke_handles_retry_exhaustion_deadline_expiry_and_clock_failure
