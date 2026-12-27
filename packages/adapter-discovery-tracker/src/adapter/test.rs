//! Shared test helpers and unit tests for [`TrackerDiscoveryAdapter`] constants and
//! construction (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides,
    ClockSubstituteServiceState, build_clock_port_substitute,
};
use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams,
    DiscoveryLocatorQueryForm, DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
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
use telemetry_capture::capture::{ArmCaptureParams, CaptureGuard, CapturedTelemetry, arm};

use crate::error::{TrackerDiscoveryError, TrackerInnerClockErrorParams};
use crate::settings::{
    TrackerDiscoverySettings, TrackerDiscoverySettingsOverrides, TrackerEndpointUrl,
    build_tracker_discovery_settings,
};

use super::{
    TRACKER_BEP15_ACTION_ANNOUNCE, TRACKER_BEP15_ACTION_CONNECT, TRACKER_BEP15_ACTION_ERROR,
    TRACKER_BEP15_PROTOCOL_ID, TRACKER_BTIH_V1_BYTE_LENGTH, TRACKER_COMPACT_IPV4_PEER_BYTES,
    TRACKER_COMPACT_IPV6_PEER_BYTES, TRACKER_DISCOVERY_TRACING_TARGET, TrackerDiscoveryAdapter,
    TrackerDiscoveryAdapterConstructorParams, TrackerDiscoveryAdapterConstructorParamsOverrides,
    build_tracker_discovery_adapter_constructor_params,
};

pub(super) fn block_on_current_thread<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("current-thread tokio runtime builds")
        .block_on(future)
}

pub(super) fn arm_adapter_telemetry(max_records: usize) -> CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec![TRACKER_DISCOVERY_TRACING_TARGET.to_owned()],
        max_records,
    })
}

pub(super) fn assert_zero_measured_durations(captured: &CapturedTelemetry) {
    let forbidden_substrings = ["elapsed", "duration", "latency", "took_ms", "wall_time"];
    for span in &captured.spans {
        for key in span.fields.keys() {
            for forbidden in forbidden_substrings {
                assert!(
                    !key.contains(forbidden),
                    "span '{}' carried forbidden duration field '{}'",
                    span.name,
                    key
                );
            }
        }
    }
    for event in &captured.events {
        for key in event.fields.keys() {
            for forbidden in forbidden_substrings {
                assert!(
                    !key.contains(forbidden),
                    "event on target '{}' carried forbidden duration field '{}'",
                    event.target,
                    key
                );
            }
        }
    }
}

pub(super) fn build_clock_for_settings(
    settings: &TrackerDiscoverySettings,
    auto_step_millis: u64,
    initial_state: ClockSubstituteServiceState,
) -> (CallClockDeps, ClockPortSubstitute) {
    let mut forms = BTreeSet::from([ClockRequestForm::MonotonicSample]);
    let granted_scope = if settings.max_retry_attempts() > 0 {
        let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: settings.retry_initial_backoff_millis(),
            max_ceiling_millis: settings.retry_backoff_ceiling_millis(),
            max_attempts: u32::from(settings.max_retry_attempts()),
        })
        .expect("admitted retry settings form valid RetryBackoffBounds");
        forms.insert(ClockRequestForm::RetryBackoffWait(retry_bounds));
        ClockAuthorityScope::MonotonicReadAndWait
    } else {
        ClockAuthorityScope::MonotonicReadOnly
    };
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: granted_scope,
        accepted_request_forms: forms,
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("valid clock declaration");
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        initial_service_state: Some(initial_state),
        auto_step_millis: Some(auto_step_millis),
        ..Default::default()
    });
    let deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(substitute.clone()),
                WiredClockMemberOverrides {
                    declaration: Some(clock_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    (deps, substitute)
}

pub(super) fn build_tracker_settings_for_urls(
    urls: Vec<String>,
    max_retry_attempts: u8,
) -> TrackerDiscoverySettings {
    let parsed_urls: Vec<TrackerEndpointUrl> = urls
        .iter()
        .enumerate()
        .map(|(idx, raw)| TrackerEndpointUrl::try_from_url(raw, idx).expect("valid test URL"))
        .collect();
    build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
        tracker_urls: Some(parsed_urls),
        max_retry_attempts: Some(max_retry_attempts),
        ..Default::default()
    })
}

pub(super) fn build_bt_v1_query(
    root_byte: u8,
    btih_byte: u8,
    codec_kind: SwarmCodecKind,
) -> (MerkleRoot, DiscoveryLocatorQuery) {
    let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [root_byte; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid merkle root");
    let btih = [btih_byte; BTIH_V1_BYTE_LENGTH];
    let hex_btih = btih
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::RootOnly { object_root },
            addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri: format!("magnet:?xt=urn:btih:{hex_btih}"),
            }),
        },
    })
    .expect("valid BitTorrentV1 locator");
    let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form: DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind,
        },
        locators: vec![locator],
    })
    .expect("valid query");
    (object_root, query)
}

pub(super) fn build_tracker_port_params(
    max_candidates_per_source: usize,
    output_codec_kind: SwarmCodecKind,
) -> DiscoveryPortParams {
    DiscoveryPortParams {
        plan_params: DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
            configured_sources: BTreeSet::from([DiscoveryIdentifier::Tracker]),
            admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            output_codec_kind,
            max_candidates_per_source,
            max_aggregated_candidates: max_candidates_per_source.max(64),
            minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
        })
        .expect("valid stage plan"),
    }
}

pub(super) fn build_fresh_payload(query: DiscoveryLocatorQuery) -> DiscoveryInvocationPayload {
    DiscoveryInvocationPayload {
        idempotency_key: build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
        envelope: DiscoveryInvocationEnvelope::Fresh(query),
    }
}

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2
/// Contract: public wire-framing and tracing constants match documented BEP-3/BEP-15/BEP-7 values and TrackerDiscoveryAdapter satisfies Send + Sync + 'static.
/// Boundary: public constant and trait-bound surface of adapter-discovery-tracker/adapter.
/// Mocked: none.
/// Arrange: compile-time Send + Sync + 'static assertion helper and public constants.
/// Act: inspect each constant and evaluate the trait-bound assertion on TrackerDiscoveryAdapter.
/// Assert: every constant equals its documented value and TrackerDiscoveryAdapter implements IDiscoveryPort + Send + Sync + 'static.
#[test]
fn constants_and_thread_safety_bounds_match_spec() {
    // Arrange
    fn assert_send_sync_static<T: IDiscoveryPort + Send + Sync + 'static>() {}

    // Act
    assert_send_sync_static::<TrackerDiscoveryAdapter>();

    // Assert
    assert_eq!(
        TRACKER_DISCOVERY_TRACING_TARGET,
        "adapter_discovery_tracker::adapter"
    );
    assert_eq!(TRACKER_BTIH_V1_BYTE_LENGTH, 20_usize);
    assert_eq!(TRACKER_BEP15_PROTOCOL_ID, 0x0000_0417_2710_1980_u64);
    assert_eq!(TRACKER_BEP15_ACTION_CONNECT, 0_u32);
    assert_eq!(TRACKER_BEP15_ACTION_ANNOUNCE, 1_u32);
    assert_eq!(TRACKER_BEP15_ACTION_ERROR, 3_u32);
    assert_eq!(TRACKER_COMPACT_IPV4_PEER_BYTES, 6_usize);
    assert_eq!(TRACKER_COMPACT_IPV6_PEER_BYTES, 18_usize);
} // constants_and_thread_safety_bounds_match_spec

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, BRANCH-ADAPTER-TRY-NEW-VALID
/// Contract: TrackerDiscoveryAdapter::try_new constructs a zero-retry adapter under MonotonicReadOnly (retry_bounds == None) and a multi-retry adapter under MonotonicReadAndWait (retry_bounds == Some(bounds)), deriving member_declaration matching settings.
/// Boundary: TrackerDiscoveryAdapter::try_new post-fold construction boundary.
/// Mocked: ClockPortSubstitute wired in CallClockDeps.
/// Arrange: zero-retry settings with MonotonicReadOnly clock and 2-retry settings with MonotonicReadAndWait clock.
/// Act: invoke TrackerDiscoveryAdapter::try_new on both parameter sets.
/// Assert: both succeed, accessors match settings/declaration/clock_identifier, zero-retry has retry_bounds() == None, and 2-retry has retry_bounds() == Some(expected_bounds).
#[test]
fn try_new_admits_zero_retry_and_multi_retry_least_authority_clocks() {
    // Arrange
    let zero_retry_settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    let (zero_clock, _) = build_clock_for_settings(
        &zero_retry_settings,
        0,
        ClockSubstituteServiceState::Operational,
    );

    let multi_retry_settings =
        build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
            max_retry_attempts: Some(2),
            retry_initial_backoff_millis: Some(100),
            retry_backoff_ceiling_millis: Some(1_000),
            ..Default::default()
        });
    let (multi_clock, _) = build_clock_for_settings(
        &multi_retry_settings,
        0,
        ClockSubstituteServiceState::Operational,
    );
    let expected_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: 100,
        max_ceiling_millis: 1_000,
        max_attempts: 2,
    })
    .expect("valid retry bounds");

    // Act
    let zero_adapter =
        TrackerDiscoveryAdapter::try_new(build_tracker_discovery_adapter_constructor_params(
            zero_clock,
            TrackerDiscoveryAdapterConstructorParamsOverrides {
                settings: Some(zero_retry_settings.clone()),
                clock_identifier: Some(ClockIdentifier::OsClock),
            },
        ))
        .expect("zero-retry adapter constructs");
    let multi_adapter =
        TrackerDiscoveryAdapter::try_new(build_tracker_discovery_adapter_constructor_params(
            multi_clock,
            TrackerDiscoveryAdapterConstructorParamsOverrides {
                settings: Some(multi_retry_settings.clone()),
                clock_identifier: Some(ClockIdentifier::OsClock),
            },
        ))
        .expect("multi-retry adapter constructs");

    // Assert
    assert_eq!(zero_adapter.settings(), &zero_retry_settings);
    assert_eq!(
        zero_adapter.member_declaration().identifier(),
        DiscoveryIdentifier::Tracker
    );
    assert_eq!(
        zero_adapter.member_declaration().max_candidates_per_query(),
        zero_retry_settings.max_candidates_per_query().get()
    );
    assert_eq!(zero_adapter.clock_identifier(), ClockIdentifier::OsClock);
    assert_eq!(zero_adapter.retry_bounds(), None);

    assert_eq!(multi_adapter.settings(), &multi_retry_settings);
    assert_eq!(multi_adapter.clock_identifier(), ClockIdentifier::OsClock);
    assert_eq!(multi_adapter.retry_bounds(), Some(expected_bounds));
} // try_new_admits_zero_retry_and_multi_retry_least_authority_clocks

/// Covers: XA-04@v4, XA-10@v3, BRANCH-ADAPTER-TRY-NEW-CLOCK-UNWIRED-OR-INSUFFICIENT
/// Contract: TrackerDiscoveryAdapter::try_new refuses unwired clock identifiers, WallClockReadOnly clocks on zero-retry settings, and MonotonicReadOnly clocks on retry-enabled settings with whole-error InnerClockFailure equality.
/// Boundary: TrackerDiscoveryAdapter::try_new clock authority verification boundary.
/// Mocked: empty CallClockDeps and under-scoped ClockPortSubstitute declarations.
/// Arrange: unwired CallClockDeps, WallClockReadOnly clock for 0-retry settings, and MonotonicReadOnly clock for 2-retry settings.
/// Act: invoke TrackerDiscoveryAdapter::try_new on all three configurations.
/// Assert: each fails with the exact expected TrackerDiscoveryError::inner_clock_failure carrying preserved ClockError details.
#[test]
fn try_new_refuses_unwired_or_insufficient_clock_authority() {
    // Arrange
    let zero_settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
        max_retry_attempts: Some(0),
        ..Default::default()
    });
    let retry_settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
        max_retry_attempts: Some(2),
        ..Default::default()
    });

    let empty_deps = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());

    let wall_only_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::WallClockReadOnly,
        accepted_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("valid wall-only clock decl");
    let wall_only_sub =
        build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
            declaration: Some(wall_only_decl.clone()),
            ..Default::default()
        });
    let wall_only_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(wall_only_sub),
                WiredClockMemberOverrides {
                    declaration: Some(wall_only_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );

    let (mono_only_deps, _) =
        build_clock_for_settings(&zero_settings, 0, ClockSubstituteServiceState::Operational);

    // Act
    let unwired_err = TrackerDiscoveryAdapter::try_new(TrackerDiscoveryAdapterConstructorParams {
        settings: zero_settings.clone(),
        clock_deps: empty_deps,
        clock_identifier: ClockIdentifier::OsClock,
    })
    .expect_err("unwired clock must fail");
    let wall_only_err =
        TrackerDiscoveryAdapter::try_new(TrackerDiscoveryAdapterConstructorParams {
            settings: zero_settings,
            clock_deps: wall_only_deps,
            clock_identifier: ClockIdentifier::OsClock,
        })
        .expect_err("wall-only clock must fail");
    let mono_only_retry_err =
        TrackerDiscoveryAdapter::try_new(TrackerDiscoveryAdapterConstructorParams {
            settings: retry_settings,
            clock_deps: mono_only_deps,
            clock_identifier: ClockIdentifier::OsClock,
        })
        .expect_err("monotonic-read-only clock must fail when retries > 0");

    // Assert
    assert_eq!(
        unwired_err,
        TrackerDiscoveryError::inner_clock_failure(TrackerInnerClockErrorParams {
            operation: ClockOperationKind::MonotonicSample,
            source: ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                    identifier: ClockIdentifier::OsClock,
                }),
            }),
        })
    );
    assert_eq!(
        wall_only_err,
        TrackerDiscoveryError::inner_clock_failure(TrackerInnerClockErrorParams {
            operation: ClockOperationKind::MonotonicSample,
            source: ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ClockProductSlot::RequestInput,
                }),
            }),
        })
    );
    assert_eq!(
        mono_only_retry_err,
        TrackerDiscoveryError::inner_clock_failure(TrackerInnerClockErrorParams {
            operation: ClockOperationKind::RetryBackoffWait,
            source: ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ClockProductSlot::RequestInput,
                }),
            }),
        })
    );
} // try_new_refuses_unwired_or_insufficient_clock_authority
