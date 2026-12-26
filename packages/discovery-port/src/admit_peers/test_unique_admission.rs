//! Unit tests for [`super::admit_peers`] multi-source unique `Ipv4`, `Ipv6`, and `64`-byte `BS16` `OverlayRelay` admission, empty-batch source omission, and `mock_admit_peers` signature conformance.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerViewOverrides, DecodeCandidatePeerParams, DiscoverySourceId,
    Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, OVERLAY_ENDPOINT_ID_BYTES,
    OverlayRelayPeerEndpointOverrides, SwarmCodecKind, build_candidate_peer_product,
    build_candidate_peer_view, build_ipv4_peer_endpoint, build_ipv6_peer_endpoint,
    build_overlay_relay_peer_endpoint,
};

use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryIdentifier,
    DiscoveryMemberCandidateBatch, DiscoveryMemberCandidateBatchOverrides,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParamsOverrides,
    EmptyDiscoveryMemberCandidateBatchParamsOverrides, build_discovery_member_candidate_batch,
    build_discovery_stage_plan_params, build_empty_discovery_member_candidate_batch_params,
};

use super::{
    AdmitPeersDepsOverrides, AdmitPeersFn, AdmitPeersParamsOverrides, AdmitPeersPayloadOverrides,
    admit_peers, build_admit_peers_deps, build_admit_peers_params, build_admit_peers_payload,
    mock_admit_peers,
};

/// Covers: SW-02@v3, BRANCH-ADMIT-PEERS-UNIQUE-SUCCESS
/// Contract: admit_peers transcodes unique multi-source Ipv4, Ipv6, and 64-byte BS16 OverlayRelay candidates into stage_output_form with duplicate_count == 0 and capacity_dropped_count == 0, omits empty validated batches from contributing_sources, and exports mock_admit_peers conforming to AdmitPeersFn.
/// Arrange: LocalNetwork + EvmAbi stage plan configuring {Local, Dht, Tracker, SeederMap} with expected_member_forms mapped for all four; empty Tracker batch; Local private-LAN Ipv4 192.168.10.5:6881 batch; Dht global-unicast Ipv6 batch; and SeederMap 64-byte BS16 OverlayRelay batch.
/// Act: invoke admit_peers with the four batches and invoke mock_admit_peers via an AdmitPeersFn binding.
/// Assert: expected_object_root == expected_root, candidate_peer_set carries LocalNetwork + EvmAbi stage form, contributing_sources == {Local, Dht, SeederMap} (excluding empty Tracker), newly_admitted_count == 3, duplicate_count == 0, capacity_dropped_count == 0, all three candidates decode under EvmAbi to exact expected CandidatePeerView records, and mock_admit_peers returns Ok.
#[test]
fn admit_peers_admits_unique_ipv4_ipv6_and_overlay_relay_candidates_and_ignores_empty_batch_sources()
 {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let expected_root = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
            DiscoveryIdentifier::SeederMap,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        ..Default::default()
    });

    let tracker_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Tracker,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let local_form = DiscoveryMemberOutputForm::LocalNetwork {
        source: DiscoveryIdentifier::Local,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let seeder_map_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::SeederMap,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

    let empty_tracker_batch =
        DiscoveryMemberCandidateBatch::empty(build_empty_discovery_member_candidate_batch_params(
            EmptyDiscoveryMemberCandidateBatchParamsOverrides {
                output_form: Some(tracker_form),
            },
        ));
    let lan_ipv4_endpoint =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([192, 168, 10, 5]),
            port: Some(6_881),
        }));
    let wan_ipv6_endpoint = CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(
        Ipv6PeerEndpointOverrides::default(),
    ));
    let overlay_endpoint = CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
        OverlayRelayPeerEndpointOverrides {
            endpoint_id: Some([0xB6_u8; OVERLAY_ENDPOINT_ID_BYTES]),
            relay_uri: Some(String::from("iroh://seeder.chaintorrent.example:4433")),
        },
    ));

    let local_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(local_form),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(local_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Local),
                        object_root: Some(expected_root),
                        endpoint: Some(lan_ipv4_endpoint.clone()),
                    })),
                },
            )]),
        });
    let dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(dht_form),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(dht_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Dht),
                        object_root: Some(expected_root),
                        endpoint: Some(wan_ipv6_endpoint.clone()),
                    })),
                },
            )]),
        });
    let seeder_map_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(seeder_map_form),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(seeder_map_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::SeederMap),
                        object_root: Some(expected_root),
                        endpoint: Some(overlay_endpoint.clone()),
                    })),
                },
            )]),
        });

    let expected_member_forms = BTreeMap::from([
        (DiscoveryIdentifier::Tracker, tracker_form),
        (DiscoveryIdentifier::Local, local_form),
        (DiscoveryIdentifier::Dht, dht_form),
        (DiscoveryIdentifier::SeederMap, seeder_map_form),
    ]);
    let mock_fn: AdmitPeersFn = mock_admit_peers;

    // Act
    let outcome = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides {
            stage_plan: Some(stage_plan),
            expected_member_forms: Some(expected_member_forms),
        }),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![
                empty_tracker_batch,
                local_batch,
                dht_batch,
                seeder_map_batch,
            ]),
            ..Default::default()
        }),
    )
    .expect("valid unique multi-source batches must be admitted");
    let mock_outcome = mock_fn(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides::default()),
        build_admit_peers_payload(AdmitPeersPayloadOverrides::default()),
    );

    // Assert
    let expected_stage_form = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    assert_eq!(outcome.expected_object_root, expected_root);
    assert_eq!(outcome.newly_admitted_count, 3);
    assert_eq!(outcome.duplicate_count, 0);
    assert_eq!(outcome.capacity_dropped_count, 0);
    assert_eq!(
        outcome.candidate_peer_set.output_form(),
        expected_stage_form
    );
    assert_eq!(
        outcome.candidate_peer_set.contributing_sources(),
        &BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::SeederMap,
        ])
    );
    let accepted_form = expected_stage_form.candidate_peer_form();
    let decoded_views: Vec<_> = outcome
        .candidate_peer_set
        .candidates()
        .iter()
        .map(|product| {
            product
                .decode_receipt(DecodeCandidatePeerParams { accepted_form })
                .expect("stage-admitted product decodes under EvmAbi")
                .view
        })
        .collect();
    assert_eq!(
        decoded_views,
        vec![
            build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Local),
                object_root: Some(expected_root),
                endpoint: Some(lan_ipv4_endpoint),
            }),
            build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                object_root: Some(expected_root),
                endpoint: Some(wan_ipv6_endpoint),
            }),
            build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::SeederMap),
                object_root: Some(expected_root),
                endpoint: Some(overlay_endpoint),
            }),
        ]
    );
    assert!(mock_outcome.is_ok());
} // admit_peers_admits_unique_ipv4_ipv6_and_overlay_relay_candidates_and_ignores_empty_batch_sources
