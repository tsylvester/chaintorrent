//! Unit tests covering runtime clock faults, call-deadline expiry, retry-budget exhaustion,
//! non-retryable socket I/O faults, malformed LAN datagrams, and valid candidate-batch truncation.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU8;

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use clock_port::error::ClockDisposition;
use clock_port::port_substitute::{
    ClockSubstituteFault, ClockSubstituteServiceState, EnqueueSubstituteFaultParams,
};
use discovery_port::declaration::{
    DiscoveryIdentifier, DiscoveryInvocationEnvelope, DiscoveryInvocationPayload,
    DiscoveryMemberOutputForm, DiscoveryPerSourceCandidateLimit,
    NonZeroU8PerSourceCandidateLimitParams,
};
use discovery_port::error::DiscoveryDisposition;
use discovery_port::port::IDiscoveryPort;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerView, DecodeCandidatePeerParams,
    DiscoverySourceId, Ipv4PeerEndpoint, SwarmCodecKind,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{
    LocalDiscoveryError, LocalDiscoveryFailureKind, LocalDiscoveryRecoveryAction,
    LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase,
};
use crate::settings::{
    LocalDiscoverySettingField, LocalDiscoverySettingsOverrides, LocalInterfaceScope,
};

use super::interface::TestSocketFaultMode;
use super::test::{
    assert_no_duration_fields, build_clock_for_declaration, build_local_plan_params,
    build_root_only_query, build_scoped_declaration, run_async,
};
use super::{
    LOCAL_DISCOVERY_TRACING_TARGET, LocalDiscoveryAdapterConstructorParamsOverrides,
    LocalDiscoverySocketBinding, LocalDiscoverySocketBindingParams, build_local_discovery_adapter,
};

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    async fn finish(mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-CLOCK-READ-OR-WAIT-FAILURE, BRANCH-INVOKE-SOCKET-SETUP-OR-IO-FAILURE, BRANCH-INVOKE-CALL-DEADLINE-EXPIRED, BRANCH-INVOKE-RETRY-BUDGET-EXHAUSTED
/// Contract: invoke preserves ClockError causes, emits setting-named deadline_elapsed and retry_backoff events, enforces 0-retry vs >0-retry budgets, and confines socket I/O errors inside LocalDiscoveryError.
/// Arrange: six LocalDiscoveryAdapter fixtures for latched clock fault, elapsed deadline, 2-retry exhaustion, 0-retry exhaustion, non-retryable socket I/O, and queued clock fault with armed telemetry capture.
/// Act: invoke each adapter on a valid Fresh query and finish telemetry capture.
/// Assert: every error downcasts to the expected LocalDiscoveryFailureKind/ClockDisposition/socket kind, retry wait accounting matches 0 vs >0 retries, deadline_elapsed and two retry_backoff events are captured, and zero duration fields appear.
#[test]
fn invoke_surfaces_clock_fault_deadline_retry_exhaustion_and_socket_io_with_telemetry() {
    run_async(async {
        // Arrange
        let key = build_stage_idempotency_key(Default::default());
        let plan = build_local_plan_params(16);
        let (_, query) = build_root_only_query(0x55);

        let decl_clock = build_scoped_declaration(LocalDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            ..LocalDiscoverySettingsOverrides::default()
        });
        let (clock_deps_fault, _) = build_clock_for_declaration(
            &decl_clock,
            0,
            ClockSubstituteServiceState::FaultLatch(ClockSubstituteFault::SourceUnavailable),
        );
        let clock_fault_adapter = build_local_discovery_adapter(
            clock_deps_fault,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl_clock),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        );

        let decl_deadline = build_scoped_declaration(LocalDiscoverySettingsOverrides {
            call_deadline_millis: Some(100),
            max_retry_attempts: Some(0),
            ..LocalDiscoverySettingsOverrides::default()
        });
        let (clock_deps_deadline, _) = build_clock_for_declaration(
            &decl_deadline,
            150,
            ClockSubstituteServiceState::Operational,
        );
        let deadline_adapter = build_local_discovery_adapter(
            clock_deps_deadline,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl_deadline),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        );

        let decl_retry = build_scoped_declaration(LocalDiscoverySettingsOverrides {
            call_deadline_millis: Some(30_000),
            retry_initial_backoff_millis: Some(50),
            retry_backoff_ceiling_millis: Some(200),
            max_retry_attempts: Some(2),
            ..LocalDiscoverySettingsOverrides::default()
        });
        let (clock_deps_retry, clock_sub_retry) =
            build_clock_for_declaration(&decl_retry, 0, ClockSubstituteServiceState::Operational);
        let retry_adapter = build_local_discovery_adapter(
            clock_deps_retry,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl_retry),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        );
        retry_adapter.set_test_socket_fault(Some(TestSocketFaultMode::SendIo {
            phase: LocalDiscoverySocketPhase::BroadcastSend,
            io_kind: LocalDiscoverySocketErrorKind::NetworkUnreachable,
            remaining_failures: 10,
        }));

        let decl_zero = build_scoped_declaration(LocalDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            ..LocalDiscoverySettingsOverrides::default()
        });
        let (clock_deps_zero, clock_sub_zero) =
            build_clock_for_declaration(&decl_zero, 0, ClockSubstituteServiceState::Operational);
        let zero_retry_adapter = build_local_discovery_adapter(
            clock_deps_zero,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl_zero),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        );
        zero_retry_adapter.set_test_socket_fault(Some(TestSocketFaultMode::SendIo {
            phase: LocalDiscoverySocketPhase::BroadcastSend,
            io_kind: LocalDiscoverySocketErrorKind::NetworkUnreachable,
            remaining_failures: 1,
        }));

        let decl_io = build_scoped_declaration(LocalDiscoverySettingsOverrides {
            max_retry_attempts: Some(2),
            ..LocalDiscoverySettingsOverrides::default()
        });
        let (clock_deps_io, _) =
            build_clock_for_declaration(&decl_io, 0, ClockSubstituteServiceState::Operational);
        let io_fault_adapter = build_local_discovery_adapter(
            clock_deps_io,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl_io),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        );
        io_fault_adapter.set_test_socket_fault(Some(TestSocketFaultMode::SendIo {
            phase: LocalDiscoverySocketPhase::BroadcastSend,
            io_kind: LocalDiscoverySocketErrorKind::PermissionDenied,
            remaining_failures: 1,
        }));

        let decl_wait_err = build_scoped_declaration(LocalDiscoverySettingsOverrides {
            max_retry_attempts: Some(2),
            ..LocalDiscoverySettingsOverrides::default()
        });
        let (clock_deps_wait_err, clock_sub_wait_err) = build_clock_for_declaration(
            &decl_wait_err,
            0,
            ClockSubstituteServiceState::Operational,
        );
        let _ = clock_sub_wait_err
            .enqueue_fault(EnqueueSubstituteFaultParams {
                fault: ClockSubstituteFault::DeadlineElapsed,
            })
            .expect("enqueue fault must succeed");
        let wait_err_adapter = build_local_discovery_adapter(
            clock_deps_wait_err,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl_wait_err),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        );

        let capture_guard = arm(ArmCaptureParams {
            targets: vec![LOCAL_DISCOVERY_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let clock_err = clock_fault_adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
                },
            )
            .await
            .expect_err("clock read fault must fail");
        let deadline_err = deadline_adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
                },
            )
            .await
            .expect_err("elapsed call deadline must fail");
        let retry_err = retry_adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
                },
            )
            .await
            .expect_err("retry budget exhaustion must fail");
        let zero_retry_err = zero_retry_adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
                },
            )
            .await
            .expect_err("0-retry exhaustion must fail");
        let io_err = io_fault_adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
                },
            )
            .await
            .expect_err("non-retryable socket io must fail");
        let wait_or_read_err = wait_err_adapter
            .invoke(
                plan,
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query),
                },
            )
            .await
            .expect_err("queued clock fault must fail");
        let captured = capture_guard.finish();

        // Assert
        let local_clock_err = clock_err
            .downcast_member_source::<LocalDiscoveryError>()
            .expect("must downcast to LocalDiscoveryError");
        assert_eq!(
            local_clock_err.kind(),
            LocalDiscoveryFailureKind::ClockDependency
        );
        assert_eq!(
            local_clock_err.clock_error().map(|e| e.disposition()),
            Some(ClockDisposition::PreEffectFailure)
        );

        let local_deadline_err = deadline_err
            .downcast_member_source::<LocalDiscoveryError>()
            .expect("must downcast to LocalDiscoveryError");
        assert_eq!(
            local_deadline_err.kind(),
            LocalDiscoveryFailureKind::CallDeadlineExpired
        );

        let local_retry_err = retry_err
            .downcast_member_source::<LocalDiscoveryError>()
            .expect("must downcast to LocalDiscoveryError");
        assert_eq!(
            local_retry_err.kind(),
            LocalDiscoveryFailureKind::RetryBudgetExhausted
        );
        assert!(clock_sub_retry.snapshot().accumulated_retry_wait_millis > 0);

        let local_zero_err = zero_retry_err
            .downcast_member_source::<LocalDiscoveryError>()
            .expect("must downcast to LocalDiscoveryError");
        assert_eq!(
            local_zero_err.kind(),
            LocalDiscoveryFailureKind::RetryBudgetExhausted
        );
        assert_eq!(clock_sub_zero.snapshot().accumulated_retry_wait_millis, 0);

        let local_io_err = io_err
            .downcast_member_source::<LocalDiscoveryError>()
            .expect("must downcast to LocalDiscoveryError");
        assert_eq!(local_io_err.kind(), LocalDiscoveryFailureKind::SocketIo);
        assert_eq!(
            local_io_err.socket_error_kind(),
            Some(LocalDiscoverySocketErrorKind::PermissionDenied)
        );
        assert_eq!(
            local_io_err.recovery_action(),
            LocalDiscoveryRecoveryAction::RetryWithBoundedBackoff
        );

        let local_queued_clock_err = wait_or_read_err
            .downcast_member_source::<LocalDiscoveryError>()
            .expect("queued clock fault must downcast to LocalDiscoveryError");
        assert_eq!(
            local_queued_clock_err.kind(),
            LocalDiscoveryFailureKind::ClockDependency
        );
        assert_eq!(
            local_queued_clock_err
                .clock_error()
                .map(|e| e.disposition()),
            Some(ClockDisposition::PreEffectFailure)
        );

        assert!(captured.events.iter().any(|e| {
            e.field("event_kind") == Some("deadline_elapsed")
                && e.field("setting") == Some(LocalDiscoverySettingField::CallDeadlineMillis.name())
        }));
        let retry_events = captured
            .events
            .iter()
            .filter(|e| e.field("event_kind") == Some("retry_backoff"))
            .count();
        assert_eq!(retry_events, 2);
        assert_no_duration_fields(&captured);
    });
} // invoke_surfaces_clock_fault_deadline_retry_exhaustion_and_socket_io_with_telemetry

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-INVOKE-MALFORMED-PEER-DATAGRAM, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH
/// Contract: invoke rejects malformed CTLD datagrams with MalformedPeerDatagram and returns ObservedUnfiltered CandidatePeerProducts capped at effective_limit with bound_reached and outcome=ok events.
/// Arrange: loopback UDP responder emitting one malformed datagram then a 3-peer CTLD v1 response, and a LocalDiscoveryAdapter capped at max_candidates_per_query=2 with armed telemetry capture.
/// Act: invoke the adapter twice (first receiving malformed bytes, then receiving the 3-peer response), abort and join the responder task, and finish telemetry capture.
/// Assert: first call fails with ValueRefusal MalformedPeerDatagram; second call returns 2 ObservedUnfiltered CandidatePeerProducts matching the first 2 peers, bound_reached and outcome=ok events are captured, and zero duration fields appear.
#[test]
fn invoke_handles_malformed_datagram_valid_peers_and_effective_limit_truncation() {
    run_async(async {
        // Arrange
        let (object_root, query) = build_root_only_query(0x77);
        let key = build_stage_idempotency_key(Default::default());

        let responder =
            tokio::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("loopback responder must bind");
        let responder_addr = responder.local_addr().expect("responder local_addr");

        let peers = vec![
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [192, 168, 1, 10],
                port: 6881,
            }),
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [192, 168, 1, 11],
                port: 6882,
            }),
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [192, 168, 1, 12],
                port: 6883,
            }),
        ];
        let valid_response = super::wire::encode_peer_response_datagram(&object_root, &peers);
        let malformed_response = b"BAD!junk".to_vec();

        let server_task = AbortOnDrop(Some(tokio::spawn(async move {
            let mut buf = [0_u8; 1_472];
            if let Ok((_, peer_addr)) = responder.recv_from(&mut buf).await {
                let _ = responder.send_to(&malformed_response, peer_addr).await;
            }
            if let Ok((_, peer_addr)) = responder.recv_from(&mut buf).await {
                let _ = responder.send_to(&valid_response, peer_addr).await;
            }
        })));

        let decl = build_scoped_declaration(LocalDiscoverySettingsOverrides {
            max_candidates_per_query: Some(DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
                NonZeroU8PerSourceCandidateLimitParams {
                    limit: NonZeroU8::new(2).expect("2 is non-zero"),
                },
            )),
            max_retry_attempts: Some(0),
            ..LocalDiscoverySettingsOverrides::default()
        });
        let (clock_deps, _) =
            build_clock_for_declaration(&decl, 0, ClockSubstituteServiceState::Operational);
        let binding = LocalDiscoverySocketBinding::try_new(LocalDiscoverySocketBindingParams {
            interface_scope: LocalInterfaceScope::LoopbackOnly,
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            target_addr: responder_addr,
        })
        .expect("loopback binding must build");
        let adapter = build_local_discovery_adapter(
            clock_deps,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl),
                socket_binding: Some(binding),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        );
        let plan = build_local_plan_params(16);

        let capture_guard = arm(ArmCaptureParams {
            targets: vec![LOCAL_DISCOVERY_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let malformed_err = adapter
            .invoke(
                plan.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
                },
            )
            .await
            .expect_err("malformed LAN datagram must fail");
        let batch = adapter
            .invoke(
                plan,
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query),
                },
            )
            .await
            .expect("valid LAN datagram must succeed");
        server_task.finish().await;
        let captured = capture_guard.finish();

        // Assert
        assert_eq!(
            malformed_err.disposition(),
            DiscoveryDisposition::ValueRefusal
        );
        let local_malformed = malformed_err
            .downcast_member_source::<LocalDiscoveryError>()
            .expect("must downcast to LocalDiscoveryError");
        assert_eq!(
            local_malformed.kind(),
            LocalDiscoveryFailureKind::MalformedPeerDatagram
        );

        assert_eq!(
            batch.output_form(),
            DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Local,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }
        );
        assert_eq!(batch.candidates().len(), 2);
        for (idx, product) in batch.candidates().iter().enumerate() {
            let decoded = product
                .decode_receipt(DecodeCandidatePeerParams {
                    accepted_form: CandidatePeerForm::ObservedUnfiltered {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    },
                })
                .expect("candidate must decode cleanly");
            assert_eq!(
                decoded.view,
                CandidatePeerView {
                    source_id: DiscoverySourceId::Local,
                    object_root,
                    endpoint: peers[idx].clone(),
                }
            );
        }
        assert!(captured.events.iter().any(|e| {
            e.field("event_kind") == Some("bound_reached")
                && e.field("setting")
                    == Some(LocalDiscoverySettingField::MaxCandidatesPerQuery.name())
        }));
        assert!(captured.events.iter().any(|e| {
            e.field("outcome") == Some("ok")
                && e.field("member") == Some("local")
                && e.field("candidate_count") == Some("2")
                && e.field("effective_limit") == Some("2")
        }));
        assert_no_duration_fields(&captured);
    });
} // invoke_handles_malformed_datagram_valid_peers_and_effective_limit_truncation
