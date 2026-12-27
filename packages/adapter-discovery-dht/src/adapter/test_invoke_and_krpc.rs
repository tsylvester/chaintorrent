//! Unit tests covering `IDiscoveryPort::invoke` pre-I/O refusals (`ResumeByKey`, acceptance,
//! locator decode / root mismatch), split `clock-port` read/wait failure propagation, and local
//! UDP bind failure confinement alongside `telemetry_capture::capture` invariants.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, MAX_REPRESENTABLE_CLOCK_MILLIS, RetryBackoffBounds,
    RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteError, ClockSubstituteFault,
    ClockSubstituteServiceState, build_clock_port_substitute,
};
use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInputSlot,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams, DiscoveryRefusalKind,
};
use discovery_port::port::{DiscoveryPortParams, IDiscoveryPort};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};
use tokio::net::UdpSocket;

use crate::error::{
    DhtClockDependencyErrorParams, DhtDiscoveryError, DhtDiscoveryFailureKind, DhtSocketErrorKind,
    DhtSocketPhase, DhtUdpSocketIoErrorParams,
};
use crate::settings::{DhtDiscoverySettingsOverrides, DhtUdpBindScope};

use super::test::{
    LoopbackKrpcServer, MockKrpcReplyMode, arm_adapter_telemetry, assert_zero_measured_durations,
    block_on_current_thread, build_bt_v1_query, build_clock_for_declaration, build_dht_port_params,
    build_fresh_payload, build_scoped_declaration,
};
use super::{
    DhtDiscoveryAdapter, DhtDiscoveryAdapterOverrides, DhtDiscoverySocketBinding,
    DhtDiscoverySocketBindingOverrides, DhtDiscoverySocketBindingParams,
    build_dht_discovery_adapter, build_dht_discovery_socket_binding,
};

pub(super) fn build_loopback_adapter(
    settings_overrides: DhtDiscoverySettingsOverrides,
    bootstrap_addrs: Vec<SocketAddr>,
    auto_step_millis: u64,
    initial_clock_state: ClockSubstituteServiceState,
) -> (
    DhtDiscoveryAdapter,
    clock_port::port_substitute::ClockPortSubstitute,
) {
    let decl = build_scoped_declaration(settings_overrides);
    let (clock_deps, clock_sub) =
        build_clock_for_declaration(&decl, auto_step_millis, initial_clock_state);
    let binding = build_dht_discovery_socket_binding(DhtDiscoverySocketBindingOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        bind_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        bootstrap_addrs: Some(bootstrap_addrs),
    });
    let adapter = build_dht_discovery_adapter(
        clock_deps,
        DhtDiscoveryAdapterOverrides {
            declaration: Some(decl),
            clock_identifier: None,
            socket_binding: Some(binding),
        },
    );
    (adapter, clock_sub)
}

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED
/// Contract: IDiscoveryPort::invoke refuses ResumeByKey and pre-decode accept_discovery failures ahead of socket or clock I/O, emitting span and err outcome telemetry with zero measured durations.
/// Arrange: 0-retry loopback DhtDiscoveryAdapter, a BitTorrentV1 query, DHT plan params, a non-DHT Local plan, and a SagaRun idempotency key.
/// Act: invoke with ResumeByKey, unselected Local plan, and SagaRun idempotency scope under armed telemetry_capture::capture.
/// Assert: zero clock invocations occur, all three errors equal their expected whole DiscoveryError values, telemetry records 3 spans and 3 error events, and zero measured durations appear.
#[test]
fn invoke_refuses_resume_by_key_and_acceptance_failures_before_io() {
    block_on_current_thread(async {
        // Arrange
        let (adapter, clock_sub) = build_loopback_adapter(
            DhtDiscoverySettingsOverrides {
                udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                max_retry_attempts: Some(0),
                ..Default::default()
            },
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6_881)],
            0,
            ClockSubstituteServiceState::Operational,
        );
        let (_, query) = build_bt_v1_query(0x11, 0x22, SwarmCodecKind::FieldFrame);
        let query_form = query.query_form();
        let key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
        let dht_params = build_dht_port_params(SwarmCodecKind::FieldFrame, 16);
        let unselected_params = DiscoveryPortParams {
            plan_params: DiscoveryStagePlanParams::try_new(
                DiscoveryStagePlanParamsConstructorParams {
                    configured_sources: BTreeSet::from([DiscoveryIdentifier::Local]),
                    admitted_peer_policy: DiscoveryAdmittedPeerPolicy::LocalNetwork,
                    output_codec_kind: SwarmCodecKind::FieldFrame,
                    max_candidates_per_source: 16,
                    max_aggregated_candidates: 16,
                    minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
                },
            )
            .expect("valid non-DHT plan"),
        };
        let bad_scope_key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            });

        // Act
        let guard = arm_adapter_telemetry(32);
        let resume_err = adapter
            .invoke(
                dht_params.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect_err("ResumeByKey refused");
        let unselected_err = adapter
            .invoke(unselected_params, build_fresh_payload(query.clone()))
            .await
            .expect_err("unselected member refused");
        let bad_scope_err = adapter
            .invoke(
                dht_params,
                DiscoveryInvocationPayload {
                    idempotency_key: bad_scope_key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query),
                },
            )
            .await
            .expect_err("SagaRun idempotency scope refused");
        let captured = guard.finish();

        // Assert
        assert_eq!(clock_sub.snapshot().invocation_count, 0);
        assert_eq!(
            resume_err,
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Dht),
                detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                    idempotency_key: key,
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                },
            })
        );
        assert_eq!(
            unselected_err,
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Dht),
                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Dht,
                },
            })
        );
        assert_eq!(
            bad_scope_err,
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Dht),
                detail: DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                        slot: DiscoveryInputSlot::LocatorQuery,
                        received_form: query_form,
                    },
                },
            })
        );
        assert_eq!(captured.spans.len(), 3);
        assert_eq!(captured.events.len(), 3);
        assert_eq!(captured.events[0].field("outcome"), Some("err"));
        assert_eq!(
            captured.events[0].field("refusal_kind"),
            Some(DiscoveryRefusalKind::UnsupportedResumeEnvelope.name())
        );
        assert_zero_measured_durations(&captured);
    });
} // invoke_refuses_resume_by_key_and_acceptance_failures_before_io

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH
/// Contract: IDiscoveryPort::invoke decodes all multi-homed locators and refuses divergent MerkleRoots with QueryObjectRootMismatch ahead of socket or clock I/O.
/// Arrange: 0-retry loopback DhtDiscoveryAdapter and a multi-homed BitTorrentV1 query whose two locators commit to distinct MerkleRoots (root_a vs root_b).
/// Act: invoke with the divergent multi-homed query under armed telemetry_capture::capture.
/// Assert: zero clock invocations occur, error equals the whole DiscoveryError(ValueRefusal, Dht, QueryObjectRootMismatch), telemetry emits refusal_kind query_object_root_mismatch, and zero measured durations appear.
#[test]
fn invoke_refuses_divergent_multi_homed_object_root_ahead_of_network_io() {
    block_on_current_thread(async {
        // Arrange
        let (adapter, clock_sub) = build_loopback_adapter(
            DhtDiscoverySettingsOverrides {
                udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                max_retry_attempts: Some(0),
                ..Default::default()
            },
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6_881)],
            0,
            ClockSubstituteServiceState::Operational,
        );
        let root_a = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: [0xAA_u8; MERKLE_ROOT_BYTE_LENGTH],
        })
        .expect("root A");
        let root_b = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: [0xBB_u8; MERKLE_ROOT_BYTE_LENGTH],
        })
        .expect("root B");
        let make_loc = |root: MerkleRoot| {
            SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                form: SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                view: SwarmLocatorView {
                    target: SwarmLocatorTargetView::RootOnly { object_root: root },
                    addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                        btih: [0x55_u8; BTIH_V1_BYTE_LENGTH],
                        magnet_uri: format!(
                            "magnet:?xt=urn:btih:{}",
                            "55".repeat(BTIH_V1_BYTE_LENGTH)
                        ),
                    }),
                },
            })
            .expect("valid locator")
        };
        let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
            query_form: DiscoveryLocatorQueryForm::RootOnly {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            locators: vec![make_loc(root_a), make_loc(root_b)],
        })
        .expect("multi-homed query");

        // Act
        let guard = arm_adapter_telemetry(16);
        let err = adapter
            .invoke(
                build_dht_port_params(SwarmCodecKind::FieldFrame, 16),
                build_fresh_payload(query),
            )
            .await
            .expect_err("divergent roots refused");
        let captured = guard.finish();

        // Assert
        assert_eq!(clock_sub.snapshot().invocation_count, 0);
        assert_eq!(
            err,
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Dht),
                detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                    expected_root: root_a,
                    actual_root: root_b,
                },
            })
        );
        assert_eq!(captured.events.len(), 1);
        assert_eq!(
            captured.events[0].field("refusal_kind"),
            Some(DiscoveryRefusalKind::QueryObjectRootMismatch.name())
        );
        assert_zero_measured_durations(&captured);
    });
} // invoke_refuses_divergent_multi_homed_object_root_ahead_of_network_io

/// Covers: XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-CLOCK-READ-OR-WAIT-FAILURE
/// Contract: IDiscoveryPort::invoke wraps read_clock and wait_clock_retry errors unchanged in DhtDiscoveryError::from_clock_error with full downcast fidelity.
/// Arrange: one adapter wired to a FaultLatch(SourceUnavailable) ClockPortSubstitute and one 1-retry adapter wired to a silent LoopbackKrpcServer and a ClockPortSubstitute initialized near MAX_REPRESENTABLE_CLOCK_MILLIS.
/// Act: invoke both adapters under armed telemetry_capture::capture.
/// Assert: read_err and wait_err equal their expected whole outer DiscoveryError and downcast DhtDiscoveryError values, their nested ClockError opaque member sources downcast to the expected ClockSubstituteError values, and zero measured durations appear.
#[test]
fn invoke_propagates_clock_read_and_wait_failures_unchanged() {
    block_on_current_thread(async {
        // Arrange
        let (read_fail_adapter, _) = build_loopback_adapter(
            DhtDiscoverySettingsOverrides {
                udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                max_retry_attempts: Some(0),
                ..Default::default()
            },
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6_881)],
            0,
            ClockSubstituteServiceState::FaultLatch(ClockSubstituteFault::SourceUnavailable),
        );

        let silent_server = LoopbackKrpcServer::spawn(MockKrpcReplyMode::Silent).await;
        let wait_decl = build_scoped_declaration(DhtDiscoverySettingsOverrides {
            udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
            call_deadline_millis: Some(5_000),
            retry_initial_backoff_millis: Some(50),
            retry_backoff_ceiling_millis: Some(500),
            max_retry_attempts: Some(1),
            ..Default::default()
        });
        let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: 50,
            max_ceiling_millis: 500,
            max_attempts: 1,
        })
        .expect("retry bounds");
        let wait_clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
            identifier: ClockIdentifier::OsClock,
            granted_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
            accepted_request_forms: BTreeSet::from([
                ClockRequestForm::MonotonicSample,
                ClockRequestForm::RetryBackoffWait(retry_bounds),
            ]),
            can_raise_post_admission_refusal_or_failure: true,
        })
        .expect("wait clock decl");
        let near_max_sub =
            build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                declaration: Some(wait_clock_decl.clone()),
                initial_monotonic_millis: Some(MAX_REPRESENTABLE_CLOCK_MILLIS.saturating_sub(10)),
                auto_step_millis: Some(0),
                ..Default::default()
            });
        let wait_clock_deps = build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(near_max_sub),
                    WiredClockMemberOverrides {
                        declaration: Some(wait_clock_decl),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        );
        let wait_fail_adapter = build_dht_discovery_adapter(
            wait_clock_deps,
            DhtDiscoveryAdapterOverrides {
                declaration: Some(wait_decl),
                clock_identifier: None,
                socket_binding: Some(build_dht_discovery_socket_binding(
                    DhtDiscoverySocketBindingOverrides {
                        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                        bind_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
                        bootstrap_addrs: Some(vec![silent_server.addr]),
                    },
                )),
            },
        );

        let (_, query) = build_bt_v1_query(0x31, 0x32, SwarmCodecKind::FieldFrame);
        let params = build_dht_port_params(SwarmCodecKind::FieldFrame, 16);

        // Act
        let guard = arm_adapter_telemetry(32);
        let read_err = read_fail_adapter
            .invoke(params.clone(), build_fresh_payload(query.clone()))
            .await
            .expect_err("clock read failure propagated");
        let wait_err = wait_fail_adapter
            .invoke(params, build_fresh_payload(query))
            .await
            .expect_err("clock retry wait failure propagated");
        let captured = guard.finish();

        // Assert
        let expected_read_clock_source = ClockSubstituteError::InjectedFaultTriggered {
            fault: ClockSubstituteFault::SourceUnavailable,
            operation: ClockOperationKind::MonotonicSample,
        };
        let expected_read_dht_err =
            DhtDiscoveryError::from_clock_error(DhtClockDependencyErrorParams {
                operation: ClockOperationKind::MonotonicSample,
                source: ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::PreEffectFailure,
                    cause: ClockErrorCause::from_member_error(expected_read_clock_source),
                }),
            });
        let read_dht_err = read_err
            .downcast_member_source::<DhtDiscoveryError>()
            .expect("read downcasts to DhtDiscoveryError");
        assert_eq!(read_dht_err, &expected_read_dht_err);
        assert_eq!(
            read_dht_err
                .clock_error()
                .and_then(ClockError::downcast_member_source::<ClockSubstituteError>),
            Some(&expected_read_clock_source)
        );
        assert_eq!(read_err, expected_read_dht_err.into_discovery_error());

        let expected_wait_clock_source = ClockSubstituteError::ClockStepOverflow {
            base_millis: MAX_REPRESENTABLE_CLOCK_MILLIS.saturating_sub(10),
            delta_millis: 50,
            max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
        };
        let expected_wait_dht_err =
            DhtDiscoveryError::from_clock_error(DhtClockDependencyErrorParams {
                operation: ClockOperationKind::RetryBackoffWait,
                source: ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::ValueRefusal,
                    cause: ClockErrorCause::from_member_error(expected_wait_clock_source),
                }),
            });
        let wait_dht_err = wait_err
            .downcast_member_source::<DhtDiscoveryError>()
            .expect("wait downcasts to DhtDiscoveryError");
        assert_eq!(wait_dht_err, &expected_wait_dht_err);
        assert_eq!(
            wait_dht_err
                .clock_error()
                .and_then(ClockError::downcast_member_source::<ClockSubstituteError>),
            Some(&expected_wait_clock_source)
        );
        assert_eq!(wait_err, expected_wait_dht_err.into_discovery_error());
        assert_zero_measured_durations(&captured);
    });
} // invoke_propagates_clock_read_and_wait_failures_unchanged

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-INVOKE-SOCKET-SETUP-OR-IO-FAILURE
/// Contract: IDiscoveryPort::invoke confines local UDP bind errors into DhtDiscoveryError::from_udp_socket_io (Bind / AddressInUse) without leaking std::io::Error.
/// Arrange: occupy an ephemeral loopback UDP port and construct a LoopbackOnly DhtDiscoveryAdapter bound to that occupied address.
/// Act: invoke the adapter under armed telemetry_capture::capture.
/// Assert: outer error equals the expected DiscoveryError, downcast DhtDiscoveryError equals DhtDiscoveryError::from_udp_socket_io(Bind, AddressInUse, raw_os_code), telemetry emits failure_kind udp_socket_io, and zero measured durations appear.
#[test]
fn invoke_confines_udp_bind_failure_in_dht_discovery_error() {
    block_on_current_thread(async {
        // Arrange
        let occupied = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("occupy loopback UDP port");
        let occupied_addr = occupied.local_addr().expect("occupied addr");
        let decl = build_scoped_declaration(DhtDiscoverySettingsOverrides {
            udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
            max_retry_attempts: Some(0),
            ..Default::default()
        });
        let (clock_deps, _) =
            build_clock_for_declaration(&decl, 0, ClockSubstituteServiceState::Operational);
        let binding = DhtDiscoverySocketBinding::try_new(DhtDiscoverySocketBindingParams {
            udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
            bind_addr: occupied_addr,
            bootstrap_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6_881)],
        })
        .expect("valid binding on occupied port");
        let adapter = build_dht_discovery_adapter(
            clock_deps,
            DhtDiscoveryAdapterOverrides {
                declaration: Some(decl),
                clock_identifier: None,
                socket_binding: Some(binding),
            },
        );
        let (_, query) = build_bt_v1_query(0x41, 0x42, SwarmCodecKind::FieldFrame);

        // Act
        let guard = arm_adapter_telemetry(16);
        let err = adapter
            .invoke(
                build_dht_port_params(SwarmCodecKind::FieldFrame, 16),
                build_fresh_payload(query),
            )
            .await
            .expect_err("bind on occupied port fails");
        let captured = guard.finish();

        // Assert
        let dht_err = err
            .downcast_member_source::<DhtDiscoveryError>()
            .expect("downcasts to DhtDiscoveryError");
        let expected_dht_err = DhtDiscoveryError::from_udp_socket_io(DhtUdpSocketIoErrorParams {
            phase: DhtSocketPhase::Bind,
            io_kind: DhtSocketErrorKind::AddressInUse,
            raw_os_code: dht_err.raw_os_code(),
        });
        assert_eq!(dht_err, &expected_dht_err);
        assert_eq!(err, expected_dht_err.into_discovery_error());
        assert_eq!(
            captured.events[0].field("failure_kind"),
            Some(DhtDiscoveryFailureKind::UdpSocketIo.name())
        );
        assert_zero_measured_durations(&captured);
        drop(occupied);
    });
} // invoke_confines_udp_bind_failure_in_dht_discovery_error
