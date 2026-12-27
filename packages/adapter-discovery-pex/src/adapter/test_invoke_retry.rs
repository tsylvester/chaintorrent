//! Unit tests for `IDiscoveryPort::invoke` retry-backoff waits, framing/transport failure
//! propagation, reached-bound telemetry, and cancel safety on `PexDiscoveryAdapter`.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{ClockIdentifier, ClockOperationKind};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port::{
    ClockCallFuture, ClockPortParams, ClockPortPayload, ClockPortReturn, IClockPort,
};
use clock_port::port_substitute::{
    ClockSubstituteError, ClockSubstituteFault, ClockSubstituteServiceState,
};
use discovery_port::declaration::{
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryMemberOutputForm,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use discovery_port::port::IDiscoveryPort;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerView, DiscoverySourceId, Ipv4PeerEndpoint,
    SwarmCodecKind, SwarmLocatorsError,
};

use crate::error::{
    PexDiscoveryError, PexInnerClockErrorParams, PexProtocolFramingErrorParams,
    PexProtocolRefusalReason, PexSocketFailureClass, PexSocketOperationKind,
    PexSocketTransportErrorParams,
};
use crate::settings::{
    PexDiscoverySettingField, PexDiscoverySettingsOverrides, build_pex_discovery_settings,
};

use super::invoke_support::{build_candidate_batch, encode_candidate_peer};

use super::test_invoke::{
    arm_pex_capture, block_on_current_thread, build_clock_deps_for_settings, build_test_adapter,
    make_key, make_pex_plan, make_query, make_root,
};
use super::{
    BEP10_EXTENDED_MESSAGE_ID, PexExchangeRoundOutput, StubPexExchangeController,
    encode_ut_pex_frame,
};

struct FailWaitClock {
    inner: Box<dyn IClockPort>,
}

impl IClockPort for FailWaitClock {
    fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
        self.inner.read(params, payload)
    }

    fn wait_retry<'a>(
        &'a self,
        _params: ClockPortParams,
        _payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        Box::pin(std::future::ready(Err(ClockError::new(
            ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::from_member_error(
                    ClockSubstituteError::InjectedFaultTriggered {
                        fault: ClockSubstituteFault::DeadlineElapsed,
                        operation: ClockOperationKind::RetryBackoffWait,
                    },
                ),
            },
        ))))
    }
}

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-RETRY-BACKOFF-WAIT-AND-ERROR
/// Contract: retry-enabled invoke waits via wait_clock_retry on retryable SocketTransport faults, emits retry_backoff_ceiling_millis event, succeeds on retry, and propagates InnerClock when wait_clock_retry fails.
/// Arrange: retry-enabled adapter with one scripted SocketTransport error followed by one valid frame, and a second adapter whose clock fails wait_retry with DeadlineElapsed.
/// Act: invoke both adapters under telemetry capture.
/// Assert: first run succeeds after 2 transport calls and emits setting = "retry_backoff_ceiling_millis"; second run returns InnerClock with RetryBackoffWait whose source downcasts to ClockError.
#[test]
fn invoke_retries_via_wait_clock_retry_and_propagates_wait_clock_error() {
    block_on_current_thread(async {
        // Arrange — success after retry
        let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
            max_retry_attempts: Some(2),
            max_observation_rounds: Some(1),
            call_deadline_millis: Some(5_000),
            retry_initial_backoff_millis: Some(100),
            retry_backoff_ceiling_millis: Some(1_000),
            ..Default::default()
        });
        let controller = StubPexExchangeController::new_empty();
        controller.push_scripted_outcome(Err(PexDiscoveryError::socket_transport(
            PexSocketTransportErrorParams {
                operation: PexSocketOperationKind::Connect,
                failure_class: PexSocketFailureClass::TimedOut,
            },
        )));
        let peer = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [198, 51, 100, 99],
            port: 6_881,
        });
        controller.push_scripted_outcome(Ok(PexExchangeRoundOutput {
            raw_frames: vec![encode_ut_pex_frame(&[peer])],
            contacted_partner_count: 1,
        }));
        let adapter = build_test_adapter(
            settings,
            build_clock_deps_for_settings(
                settings,
                10_000,
                0,
                ClockSubstituteServiceState::Operational,
                Vec::new(),
            ),
            &controller,
        );
        let guard = arm_pex_capture();

        // Act — retry succeeds
        let batch = adapter
            .invoke(
                make_pex_plan(16),
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                    envelope: DiscoveryInvocationEnvelope::Fresh(make_query(make_root(0x77))),
                },
            )
            .await
            .expect("retry succeeds");
        let captured = guard.finish();

        // Assert — retry succeeded and emitted retry_backoff_ceiling_millis
        assert_eq!(batch.candidates().len(), 1);
        assert_eq!(controller.recorded_calls().len(), 2);
        assert!(captured.events.iter().any(|ev| {
            ev.field("setting") == Some(PexDiscoverySettingField::RetryBackoffCeilingMillis.name())
        }));

        // Arrange — wait_clock_retry fails
        let wait_fail_controller = StubPexExchangeController::new_empty();
        wait_fail_controller.push_scripted_outcome(Err(PexDiscoveryError::socket_transport(
            PexSocketTransportErrorParams {
                operation: PexSocketOperationKind::Connect,
                failure_class: PexSocketFailureClass::TimedOut,
            },
        )));
        let mut members = build_clock_deps_for_settings(
            settings,
            10_000,
            0,
            ClockSubstituteServiceState::Operational,
            Vec::new(),
        )
        .members;
        let wired = members
            .remove(&ClockIdentifier::OsClock)
            .expect("wired os_clock");
        let wrapped_deps = CallClockDeps {
            members: BTreeMap::from([(
                ClockIdentifier::OsClock,
                WiredClockMember {
                    declaration: wired.declaration,
                    port: Box::new(FailWaitClock { inner: wired.port }),
                },
            )]),
        };
        let wait_fail_adapter = build_test_adapter(settings, wrapped_deps, &wait_fail_controller);

        // Act — wait_clock_retry fails
        let wait_err = wait_fail_adapter
            .invoke(
                make_pex_plan(16),
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                    envelope: DiscoveryInvocationEnvelope::Fresh(make_query(make_root(0x78))),
                },
            )
            .await
            .unwrap_err();

        // Assert — InnerClock with RetryBackoffWait preserved
        let expected_wait_cause = ClockSubstituteError::InjectedFaultTriggered {
            fault: ClockSubstituteFault::DeadlineElapsed,
            operation: ClockOperationKind::RetryBackoffWait,
        };
        let expected_wait_clock = ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::PreEffectFailure,
            cause: ClockErrorCause::from_member_error(expected_wait_cause),
        });
        let expected_wait_pex = PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
            operation: ClockOperationKind::RetryBackoffWait,
            source: ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::from_member_error(expected_wait_cause),
            }),
        });
        let expected_wait_outer = PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
            operation: ClockOperationKind::RetryBackoffWait,
            source: ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::from_member_error(expected_wait_cause),
            }),
        })
        .into_discovery_error();
        assert_eq!(wait_err, expected_wait_outer);
        let pex_wait_err = wait_err
            .downcast_member_source::<PexDiscoveryError>()
            .expect("downcasts to PexDiscoveryError");
        assert_eq!(pex_wait_err, &expected_wait_pex);
        let clock_wait_err = pex_wait_err
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .expect("downcasts to ClockError");
        assert_eq!(clock_wait_err, &expected_wait_clock);
        assert_eq!(
            clock_wait_err.downcast_member_source::<ClockSubstituteError>(),
            Some(&expected_wait_cause)
        );
    });
} // invoke_retries_via_wait_clock_retry_and_propagates_wait_clock_error

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-TRANSPORT-OR-FRAMING-FAILURE
/// Contract: invoke emits max_pex_message_bytes event on oversized frame refusal and propagates framing/exhausted-retry errors unchanged via into_discovery_error.
/// Arrange: zero-retry adapter returning one oversized 513-byte frame with max_pex_message_bytes = 512 under armed telemetry capture.
/// Act: invoke IDiscoveryPort::invoke.
/// Assert: returns ValueRefusal downcasting to FrameExceedsMaxByteLength and emits setting = "max_pex_message_bytes" plus outcome = "error".
#[test]
fn invoke_propagates_oversized_frame_refusal_and_emits_bound_event() {
    block_on_current_thread(async {
        // Arrange
        let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            max_pex_message_bytes: Some(512),
            ..Default::default()
        });
        let controller = StubPexExchangeController::with_default_output(PexExchangeRoundOutput {
            raw_frames: vec![vec![BEP10_EXTENDED_MESSAGE_ID; 513]],
            contacted_partner_count: 1,
        });
        let adapter = build_test_adapter(
            settings,
            build_clock_deps_for_settings(
                settings,
                10_000,
                0,
                ClockSubstituteServiceState::Operational,
                Vec::new(),
            ),
            &controller,
        );
        let expected_pex = PexDiscoveryError::protocol_framing(PexProtocolFramingErrorParams {
            reason: PexProtocolRefusalReason::FrameExceedsMaxByteLength,
            observed_byte_length: Some(513),
        });
        let guard = arm_pex_capture();

        // Act
        let err = adapter
            .invoke(
                make_pex_plan(16),
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                    envelope: DiscoveryInvocationEnvelope::Fresh(make_query(make_root(0x88))),
                },
            )
            .await
            .unwrap_err();
        let captured = guard.finish();

        // Assert
        let expected_outer = PexDiscoveryError::protocol_framing(PexProtocolFramingErrorParams {
            reason: PexProtocolRefusalReason::FrameExceedsMaxByteLength,
            observed_byte_length: Some(513),
        })
        .into_discovery_error();
        assert_eq!(err, expected_outer);
        assert_eq!(
            err.downcast_member_source::<PexDiscoveryError>(),
            Some(&expected_pex)
        );
        assert!(captured.events.iter().any(|ev| {
            ev.field("setting") == Some(PexDiscoverySettingField::MaxPexMessageBytes.name())
        }));
        assert!(captured.events.iter().any(|ev| {
            ev.field("outcome") == Some("error")
                && ev.field("error_kind") == Some("protocol_framing")
                && ev.field("recovery_action") == Some("isolate_peer_and_continue_discovery")
        }));
    });
} // invoke_propagates_oversized_frame_refusal_and_emits_bound_event

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-SUCCESS
/// Contract: invoke runs bounded rounds, stops at effective_limit, emits setting-named reached-bound events (max_peer_fan_out, max_observation_rounds, max_candidates_per_query) and outcome = "ok", and is cancel-safe when dropped before completion.
/// Arrange: settings with max_peer_fan_out = 2, max_observation_rounds = 1, effective_limit = 2, transport returning 3 peers and contacted_partner_count = 2.
/// Act: drop an unpolled invoke future, invoke IDiscoveryPort::invoke under armed telemetry capture, and poll a second future directly.
/// Assert: returns Ok(batch) with 2 ObservedUnfiltered Pex candidates, emits all three setting-named bound events plus outcome = "ok", and remains cancel-safe.
#[test]
fn invoke_succeeds_with_reached_bound_events_and_is_cancel_safe() {
    block_on_current_thread(async {
        // Arrange
        let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            max_peer_fan_out: Some(2),
            max_observation_rounds: Some(1),
            ..Default::default()
        });
        let peers = vec![
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [198, 51, 100, 1],
                port: 6_881,
            }),
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [198, 51, 100, 2],
                port: 6_882,
            }),
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [198, 51, 100, 3],
                port: 6_883,
            }),
        ];
        let controller = StubPexExchangeController::with_default_output(PexExchangeRoundOutput {
            raw_frames: vec![encode_ut_pex_frame(&peers)],
            contacted_partner_count: 2,
        });
        let adapter = build_test_adapter(
            settings,
            build_clock_deps_for_settings(
                settings,
                10_000,
                0,
                ClockSubstituteServiceState::Operational,
                Vec::new(),
            ),
            &controller,
        );
        let root = make_root(0x99);
        let guard = arm_pex_capture();

        // Act
        let cancelled_fut = adapter.invoke(
            make_pex_plan(2),
            DiscoveryInvocationPayload {
                idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                envelope: DiscoveryInvocationEnvelope::Fresh(make_query(root)),
            },
        );
        drop(cancelled_fut);

        let batch = adapter
            .invoke(
                make_pex_plan(2),
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                    envelope: DiscoveryInvocationEnvelope::Fresh(make_query(root)),
                },
            )
            .await
            .expect("invoke succeeds");
        let captured = guard.finish();

        // Assert
        assert_eq!(
            batch.output_form(),
            DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Pex,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }
        );
        assert_eq!(batch.candidates().len(), 2);
        assert!(captured.events.iter().any(|ev| {
            ev.field("setting") == Some(PexDiscoverySettingField::MaxPeerFanOut.name())
        }));
        assert!(captured.events.iter().any(|ev| {
            ev.field("setting") == Some(PexDiscoverySettingField::MaxObservationRounds.name())
        }));
        assert!(captured.events.iter().any(|ev| {
            ev.field("setting") == Some(PexDiscoverySettingField::MaxCandidatesPerQuery.name())
        }));
        assert!(captured.events.iter().any(|ev| {
            ev.field("outcome") == Some("ok")
                && ev.field("candidate_count") == Some("2")
                && ev.field("rounds_completed") == Some("1")
        }));

        let mut fut = adapter.invoke(
            make_pex_plan(2),
            DiscoveryInvocationPayload {
                idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                envelope: DiscoveryInvocationEnvelope::Fresh(make_query(root)),
            },
        );
        let mut cx = Context::from_waker(Waker::noop());
        let poll_result = fut.as_mut().poll(&mut cx);
        assert!(matches!(poll_result, Poll::Ready(Ok(_))));
    });
} // invoke_succeeds_with_reached_bound_events_and_is_cancel_safe

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-CANDIDATE-ENCODE-FAILURE
/// Contract: candidate-peer encoding and member-batch construction surface typed SwarmLocators and Declaration ValueRefusal errors attributed to Pex.
/// Arrange: a LocalNetwork output form with port-0 IPv4 endpoint for encode_candidate_peer, and a FieldFrame output form paired with an EvmAbi candidate product for build_candidate_batch.
/// Act: call encode_candidate_peer and build_candidate_batch.
/// Assert: both return exact ValueRefusal DiscoveryError values carrying SwarmLocators(ZeroPeerPort) and Declaration(MemberCandidateFormMismatch).
#[test]
fn invoke_candidate_encode_and_batch_build_surface_value_refusals() {
    // Arrange
    let root = make_root(0xAA);
    let local_output_form = DiscoveryMemberOutputForm::LocalNetwork {
        source: DiscoveryIdentifier::Pex,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let zero_port_endpoint = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
        octets: [198, 51, 100, 1],
        port: 0,
    });
    let expected_encode_err =
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Pex),
            detail: DiscoveryRefusalDetail::SwarmLocators(SwarmLocatorsError::ZeroPeerPort),
        });

    let field_frame_output_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Pex,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let mismatched_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let mismatched_candidate =
        CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
            form: mismatched_form,
            view: CandidatePeerView {
                source_id: DiscoverySourceId::Pex,
                object_root: root,
                endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                    octets: [198, 51, 100, 2],
                    port: 6_881,
                }),
            },
        })
        .expect("valid EvmAbi candidate product");
    let expected_batch_err =
        DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Pex),
            detail: DiscoveryRefusalDetail::Declaration(
                DiscoveryDeclarationError::MemberCandidateFormMismatch {
                    expected_form: field_frame_output_form.candidate_peer_form(),
                    actual_form: mismatched_form,
                },
            ),
        });

    // Act
    let encode_result = encode_candidate_peer(local_output_form, root, zero_port_endpoint);
    let batch_result = build_candidate_batch(field_frame_output_form, vec![mismatched_candidate]);

    // Assert
    assert_eq!(encode_result, Err(expected_encode_err));
    assert_eq!(batch_result, Err(expected_batch_err));
} // invoke_candidate_encode_and_batch_build_surface_value_refusals
