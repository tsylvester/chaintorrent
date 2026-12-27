//! Unit tests for `IDiscoveryPort::invoke` refusal, locator-decode, clock-read, and deadline
//! branches on `PexDiscoveryAdapter`.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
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
    DiscoveryRefusalDetailErrorParams,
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
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{
    PexCallDeadlineExceededErrorParams, PexDiscoveryError, PexInnerClockErrorParams,
};
use crate::settings::{
    PexDiscoverySettingField, PexDiscoverySettings, PexDiscoverySettingsOverrides,
    build_pex_discovery_settings,
};

use super::{
    PEX_INVOKE_SPAN_NAME, PEX_TELEMETRY_TARGET, PexDiscoveryAdapter, PexDiscoveryAdapterOverrides,
    StubPexExchangeController, build_pex_discovery_adapter,
};

pub(super) fn block_on_current_thread<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build current-thread tokio runtime")
        .block_on(future)
}

pub(super) fn make_key(scope_kind: IdempotencyScopeKind) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid StageIdempotencyKey")
}

pub(super) fn make_root(byte: u8) -> MerkleRoot {
    MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [byte; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid MerkleRoot")
}

pub(super) fn make_btih_locator(object_root: MerkleRoot, btih_byte: u8) -> SwarmLocatorProduct {
    let hex_byte = format!("{btih_byte:02x}");
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::RootOnly { object_root },
            addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih: [btih_byte; BTIH_V1_BYTE_LENGTH],
                magnet_uri: format!(
                    "magnet:?xt=urn:btih:{}",
                    hex_byte.repeat(BTIH_V1_BYTE_LENGTH)
                ),
            }),
        },
    })
    .expect("valid BitTorrentV1 SwarmLocatorProduct")
}

pub(super) fn make_query(object_root: MerkleRoot) -> DiscoveryLocatorQuery {
    DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form: DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        locators: vec![make_btih_locator(object_root, 0xAB)],
    })
    .expect("valid DiscoveryLocatorQuery")
}

pub(super) fn make_pex_plan(max_candidates_per_source: usize) -> DiscoveryPortParams {
    DiscoveryPortParams {
        plan_params: DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
            configured_sources: BTreeSet::from([DiscoveryIdentifier::Pex]),
            admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            output_codec_kind: SwarmCodecKind::FieldFrame,
            max_candidates_per_source,
            max_aggregated_candidates: 128,
            minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
        })
        .expect("valid DiscoveryStagePlanParams"),
    }
}

pub(super) fn build_clock_deps_for_settings(
    settings: PexDiscoverySettings,
    initial_monotonic_millis: u64,
    auto_step_millis: u64,
    initial_service_state: ClockSubstituteServiceState,
    queued_faults: Vec<ClockSubstituteFault>,
) -> CallClockDeps {
    let (scope, forms) = if settings.max_retry_attempts() == 0 {
        (
            ClockAuthorityScope::MonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
        )
    } else {
        let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: settings.retry_initial_backoff_millis(),
            max_ceiling_millis: settings.retry_backoff_ceiling_millis(),
            max_attempts: u32::from(settings.max_retry_attempts()),
        })
        .expect("valid bounds");
        (
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([
                ClockRequestForm::MonotonicSample,
                ClockRequestForm::RetryBackoffWait(bounds),
            ]),
        )
    };
    let declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: scope,
        accepted_request_forms: forms,
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("valid ClockDeclaration");
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(declaration.clone()),
        initial_service_state: Some(initial_service_state),
        initial_monotonic_millis: Some(initial_monotonic_millis),
        auto_step_millis: Some(auto_step_millis),
        queued_faults: Some(queued_faults),
        ..Default::default()
    });
    CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration,
                port: Box::new(substitute),
            },
        )]),
    }
}

pub(super) fn build_test_adapter(
    settings: PexDiscoverySettings,
    clock_deps: CallClockDeps,
    controller: &StubPexExchangeController,
) -> PexDiscoveryAdapter {
    build_pex_discovery_adapter(
        clock_deps,
        Box::new(controller.into_transport()),
        PexDiscoveryAdapterOverrides {
            settings: Some(settings),
            ..Default::default()
        },
    )
}

fn build_zero_retry_operational_adapter(
    controller: &StubPexExchangeController,
) -> PexDiscoveryAdapter {
    let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    build_test_adapter(
        settings,
        build_clock_deps_for_settings(
            settings,
            10_000,
            0,
            ClockSubstituteServiceState::Operational,
            Vec::new(),
        ),
        controller,
    )
}

pub(super) fn arm_pex_capture() -> telemetry_capture::capture::CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec![PEX_TELEMETRY_TARGET.to_owned()],
        max_records: 64,
    })
}

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-UNSUPPORTED-RESUME
/// Contract: invoke refuses DiscoveryInvocationEnvelope::ResumeByKey ahead of clock or transport calls and emits an error outcome event inside discovery_pex_invoke.
/// Arrange: zero-retry adapter, armed telemetry capture, and ResumeByKey payload.
/// Act: invoke IDiscoveryPort::invoke.
/// Assert: returns exact UnsupportedResumeEnvelope ValueRefusal, zero transport calls, and captured span + error event with zero duration fields.
#[test]
fn invoke_refuses_resume_by_key_and_emits_telemetry() {
    block_on_current_thread(async {
        // Arrange
        let controller = StubPexExchangeController::new_empty();
        let adapter = build_zero_retry_operational_adapter(&controller);
        let key = make_key(IdempotencyScopeKind::StageExecution);
        let expected = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Pex),
            detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                idempotency_key: key,
                effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
            },
        });
        let guard = arm_pex_capture();

        // Act
        let result = adapter
            .invoke(
                make_pex_plan(16),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::ResumeByKey,
                },
            )
            .await;
        let captured = guard.finish();

        // Assert
        assert_eq!(result, Err(expected));
        assert!(controller.recorded_calls().is_empty());
        assert_eq!(captured.spans.len(), 1);
        assert_eq!(captured.spans[0].name, PEX_INVOKE_SPAN_NAME);
        assert_eq!(captured.spans[0].field("member_id"), Some("pex"));
        assert_eq!(captured.events.len(), 1);
        assert_eq!(captured.events[0].field("outcome"), Some("error"));
        assert_eq!(
            captured.events[0].field("disposition"),
            Some("value_refusal")
        );
        assert_eq!(
            captured.events[0].field("refusal_detail"),
            Some("unsupported_resume_envelope")
        );
        assert!(
            captured.events[0]
                .fields
                .keys()
                .all(|k| !k.contains("duration"))
        );
    });
} // invoke_refuses_resume_by_key_and_emits_telemetry

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-UNSELECTED-MEMBER
/// Contract: invoke refuses Fresh queries when DiscoveryIdentifier::Pex is absent from plan_params.configured_sources().
/// Arrange: stage plan selecting only Dht, zero-retry adapter, and Fresh query.
/// Act: invoke IDiscoveryPort::invoke.
/// Assert: returns exact UnselectedIdentifier ValueRefusal and zero transport calls.
#[test]
fn invoke_refuses_unselected_member() {
    block_on_current_thread(async {
        // Arrange
        let controller = StubPexExchangeController::new_empty();
        let adapter = build_zero_retry_operational_adapter(&controller);
        let dht_only_params = DiscoveryPortParams {
            plan_params: DiscoveryStagePlanParams::try_new(
                DiscoveryStagePlanParamsConstructorParams {
                    configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
                    admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
                    output_codec_kind: SwarmCodecKind::FieldFrame,
                    max_candidates_per_source: 16,
                    max_aggregated_candidates: 64,
                    minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
                },
            )
            .expect("valid Dht plan"),
        };
        let expected = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Pex),
            detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                identifier: DiscoveryIdentifier::Pex,
            },
        });

        // Act
        let result = adapter
            .invoke(
                dht_only_params,
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                    envelope: DiscoveryInvocationEnvelope::Fresh(make_query(make_root(0x33))),
                },
            )
            .await;

        // Assert
        assert_eq!(result, Err(expected));
        assert!(controller.recorded_calls().is_empty());
    });
} // invoke_refuses_unselected_member

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-RECEIPT-ACCEPTANCE-REFUSED
/// Contract: invoke refuses disallowed IdempotencyScopeKind ahead of locator decode or transport calls via pre-decode accept_discovery.
/// Arrange: SagaRun StageIdempotencyKey with valid Fresh query.
/// Act: invoke IDiscoveryPort::invoke.
/// Assert: returns exact ReceiptFormRefusal ValueRefusal attributed to Pex with zero transport calls.
#[test]
fn invoke_refuses_disallowed_idempotency_scope_at_receipt_acceptance() {
    block_on_current_thread(async {
        // Arrange
        let controller = StubPexExchangeController::new_empty();
        let adapter = build_zero_retry_operational_adapter(&controller);
        let query = make_query(make_root(0x44));
        let expected = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Pex),
            detail: DiscoveryRefusalDetail::ReceiptFormRefusal {
                mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                    slot: DiscoveryInputSlot::LocatorQuery,
                    received_form: query.query_form(),
                },
            },
        });

        // Act
        let result = adapter
            .invoke(
                make_pex_plan(16),
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::SagaRun),
                    envelope: DiscoveryInvocationEnvelope::Fresh(query),
                },
            )
            .await;

        // Assert
        assert_eq!(result, Err(expected));
        assert!(controller.recorded_calls().is_empty());
    });
} // invoke_refuses_disallowed_idempotency_scope_at_receipt_acceptance

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH
/// Contract: invoke refuses multi-homed queries whose secondary locator decodes to a different MerkleRoot.
/// Arrange: two BitTorrentV1 locators with distinct MerkleRoots (0x10 vs 0x20).
/// Act: invoke IDiscoveryPort::invoke.
/// Assert: returns exact QueryObjectRootMismatch ValueRefusal attributed to Pex with zero transport calls.
#[test]
fn invoke_refuses_multi_homed_locator_root_mismatch() {
    block_on_current_thread(async {
        // Arrange
        let controller = StubPexExchangeController::new_empty();
        let adapter = build_zero_retry_operational_adapter(&controller);
        let primary_root = make_root(0x10);
        let secondary_root = make_root(0x20);
        let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
            query_form: DiscoveryLocatorQueryForm::RootOnly {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            locators: vec![
                make_btih_locator(primary_root, 0x01),
                make_btih_locator(secondary_root, 0x02),
            ],
        })
        .expect("valid multi-homed query");
        let expected = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: Some(DiscoveryIdentifier::Pex),
            detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                expected_root: primary_root,
                actual_root: secondary_root,
            },
        });

        // Act
        let result = adapter
            .invoke(
                make_pex_plan(16),
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                    envelope: DiscoveryInvocationEnvelope::Fresh(query),
                },
            )
            .await;

        // Assert
        assert_eq!(result, Err(expected));
        assert!(controller.recorded_calls().is_empty());
    });
} // invoke_refuses_multi_homed_locator_root_mismatch

/// Covers: XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-CLOCK-READ-ERROR
/// Contract: invoke preserves ClockError unchanged inside PexDiscoveryError::inner_clock when read_clock fails.
/// Arrange: clock substitute latched with SourceUnavailable fault.
/// Act: invoke IDiscoveryPort::invoke.
/// Assert: returns Err(DiscoveryError) downcasting to PexDiscoveryError (InnerClock, MonotonicSample) whose Error::source() downcasts to &ClockError.
#[test]
fn invoke_preserves_inner_clock_error_on_read_clock_failure() {
    block_on_current_thread(async {
        // Arrange
        let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            ..Default::default()
        });
        let controller = StubPexExchangeController::new_empty();
        let adapter = build_test_adapter(
            settings,
            build_clock_deps_for_settings(
                settings,
                10_000,
                0,
                ClockSubstituteServiceState::FaultLatch(ClockSubstituteFault::SourceUnavailable),
                Vec::new(),
            ),
            &controller,
        );

        // Act
        let err = adapter
            .invoke(
                make_pex_plan(16),
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                    envelope: DiscoveryInvocationEnvelope::Fresh(make_query(make_root(0x55))),
                },
            )
            .await
            .unwrap_err();

        // Assert
        let expected_clock_cause = ClockSubstituteError::InjectedFaultTriggered {
            fault: ClockSubstituteFault::SourceUnavailable,
            operation: ClockOperationKind::MonotonicSample,
        };
        let make_clock_err = || {
            ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::PreEffectFailure,
                cause: ClockErrorCause::from_member_error(expected_clock_cause),
            })
        };
        let expected_clock = make_clock_err();
        let expected_pex = PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
            operation: ClockOperationKind::MonotonicSample,
            source: make_clock_err(),
        });
        let expected_outer = PexDiscoveryError::inner_clock(PexInnerClockErrorParams {
            operation: ClockOperationKind::MonotonicSample,
            source: make_clock_err(),
        })
        .into_discovery_error();
        assert_eq!(err, expected_outer);
        let pex_err = err
            .downcast_member_source::<PexDiscoveryError>()
            .expect("downcasts to PexDiscoveryError");
        assert_eq!(pex_err, &expected_pex);
        let clock_err = pex_err
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .expect("downcasts to ClockError");
        assert_eq!(clock_err, &expected_clock);
        assert_eq!(
            clock_err.downcast_member_source::<ClockSubstituteError>(),
            Some(&expected_clock_cause)
        );
    });
} // invoke_preserves_inner_clock_error_on_read_clock_failure

/// Covers: XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-CALL-DEADLINE-EXCEEDED
/// Contract: invoke halts with CallDeadlineExceeded and emits a setting-named call_deadline_millis event when monotonic clock reaches or exceeds deadline.
/// Arrange: clock starting at MAX_REPRESENTABLE_CLOCK_MILLIS so start >= deadline immediately, with armed telemetry capture.
/// Act: invoke IDiscoveryPort::invoke.
/// Assert: returns Err(DiscoveryError) downcasting to CallDeadlineExceeded and emits setting = "call_deadline_millis" with zero duration fields.
#[test]
fn invoke_halts_on_call_deadline_exceeded_and_emits_setting_event() {
    block_on_current_thread(async {
        // Arrange
        let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
            max_retry_attempts: Some(0),
            call_deadline_millis: Some(500),
            ..Default::default()
        });
        let controller = StubPexExchangeController::new_empty();
        let adapter = build_test_adapter(
            settings,
            build_clock_deps_for_settings(
                settings,
                MAX_REPRESENTABLE_CLOCK_MILLIS,
                0,
                ClockSubstituteServiceState::Operational,
                Vec::new(),
            ),
            &controller,
        );
        let expected_pex =
            PexDiscoveryError::call_deadline_exceeded(PexCallDeadlineExceededErrorParams {
                deadline_millis: 500,
            });
        let guard = arm_pex_capture();

        // Act
        let err = adapter
            .invoke(
                make_pex_plan(16),
                DiscoveryInvocationPayload {
                    idempotency_key: make_key(IdempotencyScopeKind::StageExecution),
                    envelope: DiscoveryInvocationEnvelope::Fresh(make_query(make_root(0x66))),
                },
            )
            .await
            .unwrap_err();
        let captured = guard.finish();

        // Assert
        let expected_outer =
            PexDiscoveryError::call_deadline_exceeded(PexCallDeadlineExceededErrorParams {
                deadline_millis: 500,
            })
            .into_discovery_error();
        assert_eq!(err, expected_outer);
        assert_eq!(
            err.downcast_member_source::<PexDiscoveryError>(),
            Some(&expected_pex)
        );
        assert!(captured.events.iter().any(|ev| {
            ev.field("setting") == Some(PexDiscoverySettingField::CallDeadlineMillis.name())
                && ev.field("deadline_millis") == Some("500")
        }));
        assert!(
            captured
                .events
                .iter()
                .all(|ev| ev.fields.keys().all(|k| !k.contains("duration")))
        );
    });
} // invoke_halts_on_call_deadline_exceeded_and_emits_setting_event
