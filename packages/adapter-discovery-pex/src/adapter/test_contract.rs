//! Producer-contract, consumer-contract, port-contract, and `admit_peers` + `telemetry-capture`
//! integration tests for [`super::PexDiscoveryAdapter`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use discovery_port::admit_peers::{
    AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload, admit_peers,
};
use discovery_port::call::{
    DiscoveryConsumerContractDeps, DiscoveryConsumerContractParams,
    DiscoveryConsumerContractPayload, DiscoveryProducerContractDeps,
    DiscoveryProducerContractParams, DiscoveryProducerContractPayload,
    run_discovery_consumer_contract, run_discovery_producer_contract,
};
use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams,
    DiscoveryLocatorQueryForm, DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
};
use discovery_port::port::{DiscoveryPortParams, IDiscoveryPort};
use discovery_port::port_substitute::{
    DiscoveryPortContractDeps, DiscoveryPortContractParams, DiscoveryPortContractPayload,
    run_discovery_port_contract,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, CandidatePeerEndpoint, Ipv4PeerEndpoint,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
    SwarmLocatorView,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::{PexDiscoverySettingsOverrides, build_pex_discovery_settings};

use super::{
    PEX_INVOKE_SPAN_NAME, PEX_TELEMETRY_TARGET, PexDiscoveryAdapter, PexDiscoveryAdapterOverrides,
    PexDiscoveryContractFixture, PexExchangeRoundOutput, StubPexExchangeController,
    build_pex_discovery_adapter, encode_ut_pex_frame,
};

fn build_contract_adapter_and_fixture() -> (
    Arc<PexDiscoveryAdapter>,
    Arc<PexDiscoveryContractFixture>,
    StubPexExchangeController,
) {
    let settings = build_pex_discovery_settings(PexDiscoverySettingsOverrides {
        max_retry_attempts: Some(0),
        max_observation_rounds: Some(1),
        ..Default::default()
    });
    let declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
        accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("valid read-only clock declaration");
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(declaration.clone()),
        initial_monotonic_millis: Some(10_000),
        auto_step_millis: Some(0),
        ..Default::default()
    });
    let clock_deps = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration,
                port: Box::new(substitute),
            },
        )]),
    };
    let controller = StubPexExchangeController::new_empty();
    let adapter = build_pex_discovery_adapter(
        clock_deps,
        Box::new(controller.into_transport()),
        PexDiscoveryAdapterOverrides {
            settings: Some(settings),
            ..Default::default()
        },
    );
    let fixture = Arc::new(controller.into_contract_fixture());
    (Arc::new(adapter), fixture, controller)
}

fn contract_key() -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [0x5A_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0xA5_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid StageIdempotencyKey")
}

fn block_on_current_thread<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build current-thread tokio runtime")
        .block_on(future)
}

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-SUCCESS
/// Contract: PexDiscoveryAdapter passes discovery-port run_discovery_producer_contract across all 12 accepted BitTorrentV1 query forms and both output codecs.
/// Arrange: zero-retry PexDiscoveryAdapter wired with MonotonicReadOnly clock and PexDiscoveryContractFixture.
/// Act: execute run_discovery_producer_contract with 1 case per accepted form.
/// Assert: returns Ok with cases_verified > 0.
#[test]
fn pex_adapter_passes_discovery_producer_contract() {
    block_on_current_thread(async {
        // Arrange
        let (adapter, fixture, _controller) = build_contract_adapter_and_fixture();
        let declaration = adapter.declaration().clone();
        let deps = DiscoveryProducerContractDeps {
            port: adapter,
            fixture,
        };

        // Act
        let report = run_discovery_producer_contract(
            &deps,
            DiscoveryProducerContractParams {
                declaration,
                seeder_map_chain_service: None,
                cases_per_accepted_form: 1,
            },
            DiscoveryProducerContractPayload {
                idempotency_key: contract_key(),
                regression_cases: Vec::new(),
            },
        )
        .await
        .expect("producer contract passes");

        // Assert
        assert!(report.cases_verified > 0);
    });
} // pex_adapter_passes_discovery_producer_contract

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-RECEIPT-ACCEPTANCE-REFUSED, BRANCH-PEX-INVOKE-UNSELECTED-MEMBER, BRANCH-PEX-INVOKE-UNSUPPORTED-RESUME, BRANCH-PEX-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH
/// Contract: PexDiscoveryAdapter passes discovery-port run_discovery_consumer_contract including unaccepted MerkleStreamNative refusals, unselected member, ResumeByKey, malformed locators, and divergent roots.
/// Arrange: zero-retry PexDiscoveryAdapter wired with MonotonicReadOnly clock and PexDiscoveryContractFixture.
/// Act: execute run_discovery_consumer_contract with 1 case per accepted form.
/// Assert: returns Ok with cases_verified > 0.
#[test]
fn pex_adapter_passes_discovery_consumer_contract() {
    block_on_current_thread(async {
        // Arrange
        let (adapter, fixture, _controller) = build_contract_adapter_and_fixture();
        let declaration = adapter.declaration().clone();
        let deps = DiscoveryConsumerContractDeps {
            port: adapter,
            fixture,
        };

        // Act
        let report = run_discovery_consumer_contract(
            &deps,
            DiscoveryConsumerContractParams {
                declaration,
                seeder_map_chain_service: None,
                cases_per_accepted_form: 1,
            },
            DiscoveryConsumerContractPayload {
                idempotency_key: contract_key(),
                regression_cases: Vec::new(),
            },
        )
        .await
        .expect("consumer contract passes");

        // Assert
        assert!(report.cases_verified > 0);
    });
} // pex_adapter_passes_discovery_consumer_contract

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-SUCCESS, BRANCH-PEX-INVOKE-TRANSPORT-OR-FRAMING-FAILURE
/// Contract: PexDiscoveryAdapter passes discovery-port run_discovery_port_contract including empty-swarm, announced-swarm, outer-edge fault attribution, and non-authoritative sibling resilience.
/// Arrange: zero-retry PexDiscoveryAdapter wired with MonotonicReadOnly clock and PexDiscoveryContractFixture serving as both fixture and harness.
/// Act: execute run_discovery_port_contract with 1 case per accepted form.
/// Assert: returns Ok with total_cases_verified > 0.
#[test]
fn pex_adapter_passes_discovery_port_contract() {
    block_on_current_thread(async {
        // Arrange
        let (adapter, fixture, _controller) = build_contract_adapter_and_fixture();
        let declaration = adapter.declaration().clone();
        let deps = DiscoveryPortContractDeps {
            port: adapter,
            fixture: fixture.clone(),
            harness: fixture,
        };

        // Act
        let report = run_discovery_port_contract(
            &deps,
            DiscoveryPortContractParams {
                declaration,
                seeder_map_chain_service: None,
                cases_per_accepted_form: 1,
            },
            DiscoveryPortContractPayload {
                idempotency_key: contract_key(),
                producer_regressions: Vec::new(),
                consumer_regressions: Vec::new(),
            },
        )
        .await
        .expect("port contract passes");

        // Assert
        assert!(report.total_cases_verified > 0);
    });
} // pex_adapter_passes_discovery_port_contract

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-PEX-INVOKE-SUCCESS
/// Contract: ObservedUnfiltered PEX batches admit global-unicast peers and refuse private/bogon endpoints through discovery_port::admit_peers while emitting secret-free spans and zero measured durations.
/// Arrange: PexDiscoveryAdapter returning a clean GlobalUnicast peer (1.1.1.1:6881) on the first call and an RFC1918 peer (10.0.0.1:6881) on the second call, under a GlobalUnicast stage plan and armed telemetry capture.
/// Act: invoke PexDiscoveryAdapter::invoke twice and pass each resulting batch into discovery_port::admit_peers.
/// Assert: the clean batch is admitted with newly_admitted_count == 1, the private-IP batch is refused by admit_peers with ValueRefusal, and captured telemetry records discovery_pex_invoke + outcome = "ok" with zero duration fields.
#[test]
fn pex_observed_unfiltered_batch_filters_bogons_via_admit_peers_with_telemetry() {
    block_on_current_thread(async {
        // Arrange
        let (adapter, _fixture, controller) = build_contract_adapter_and_fixture();
        let public_peer = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        });
        let bogon_peer = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [10, 0, 0, 1],
            port: 6_881,
        });
        let root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: [0xCD_u8; MERKLE_ROOT_BYTE_LENGTH],
        })
        .expect("valid root");
        let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            view: SwarmLocatorView {
                target: SwarmLocatorTargetView::RootOnly { object_root: root },
                addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih: [0xEF_u8; BTIH_V1_BYTE_LENGTH],
                    magnet_uri: format!("magnet:?xt=urn:btih:{}", "ef".repeat(BTIH_V1_BYTE_LENGTH)),
                }),
            },
        })
        .expect("valid locator");
        let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
            query_form: DiscoveryLocatorQueryForm::RootOnly {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            locators: vec![locator],
        })
        .expect("valid query");
        let stage_plan =
            DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
                configured_sources: BTreeSet::from([DiscoveryIdentifier::Pex]),
                admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
                output_codec_kind: SwarmCodecKind::FieldFrame,
                max_candidates_per_source: 16,
                max_aggregated_candidates: 64,
                minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
            })
            .expect("valid stage plan");
        let guard = arm(ArmCaptureParams {
            targets: vec![PEX_TELEMETRY_TARGET.to_owned()],
            max_records: 32,
        });

        // Act — clean global-unicast peer
        controller.set_default_output(PexExchangeRoundOutput {
            raw_frames: vec![encode_ut_pex_frame(&[public_peer])],
            contacted_partner_count: 1,
        });
        let clean_batch = adapter
            .invoke(
                DiscoveryPortParams {
                    plan_params: stage_plan.clone(),
                },
                DiscoveryInvocationPayload {
                    idempotency_key: contract_key(),
                    envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
                },
            )
            .await
            .expect("pex invoke succeeds for clean peer");
        let admitted = admit_peers(
            &AdmitPeersDeps,
            AdmitPeersParams {
                stage_plan: stage_plan.clone(),
                expected_member_forms: BTreeMap::new(),
            },
            AdmitPeersPayload {
                query: query.clone(),
                existing_peer_set: None,
                batches: vec![clean_batch.clone()],
            },
        )
        .expect("admit_peers admits global unicast peer");

        // Act — private RFC1918 peer emitted as ObservedUnfiltered, refused by admit_peers
        controller.set_default_output(PexExchangeRoundOutput {
            raw_frames: vec![encode_ut_pex_frame(&[bogon_peer])],
            contacted_partner_count: 1,
        });
        let bogon_batch = adapter
            .invoke(
                DiscoveryPortParams {
                    plan_params: stage_plan.clone(),
                },
                DiscoveryInvocationPayload {
                    idempotency_key: contract_key(),
                    envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
                },
            )
            .await
            .expect("pex emits ObservedUnfiltered batch");
        let bogon_admit_err = admit_peers(
            &AdmitPeersDeps,
            AdmitPeersParams {
                stage_plan,
                expected_member_forms: BTreeMap::new(),
            },
            AdmitPeersPayload {
                query,
                existing_peer_set: None,
                batches: vec![bogon_batch.clone()],
            },
        )
        .unwrap_err();
        let captured = guard.finish();

        // Assert
        assert_eq!(clean_batch.candidates().len(), 1);
        assert_eq!(admitted.newly_admitted_count, 1);
        assert_eq!(admitted.candidate_peer_set.candidates().len(), 1);
        assert_eq!(bogon_batch.candidates().len(), 1);
        assert_eq!(
            bogon_admit_err.disposition(),
            discovery_port::error::DiscoveryDisposition::ValueRefusal
        );
        assert_eq!(captured.spans.len(), 2);
        assert_eq!(captured.spans[0].name, PEX_INVOKE_SPAN_NAME);
        assert!(
            captured
                .events
                .iter()
                .any(|ev| ev.field("outcome") == Some("ok"))
        );
        assert!(
            captured
                .events
                .iter()
                .all(|ev| ev.fields.keys().all(|k| !k.contains("duration")))
        );
    });
} // pex_observed_unfiltered_batch_filters_bogons_via_admit_peers_with_telemetry
