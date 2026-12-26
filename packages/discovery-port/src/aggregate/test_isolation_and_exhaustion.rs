//! Unit tests for [`super::aggregate_discovery`] partial non-authoritative source isolation with honest sibling success (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerForm, CandidatePeerPolicy,
    CandidatePeerProductConstructorParamsOverrides, CandidatePeerViewOverrides,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, DiscoverySourceId,
    Ipv4PeerEndpointOverrides, OverlayRelayPeerEndpointOverrides, PeerIpReachability,
    SwarmCodecKind, SwarmLocatorKind, build_candidate_peer_product, build_candidate_peer_view,
    build_ipv4_peer_endpoint, build_overlay_relay_peer_endpoint,
};

use crate::acceptance::{
    SeederMapChainServiceFormsOverrides, build_seeder_map_chain_service_forms,
};
use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryDeclarationError, DiscoveryDeclarationOverrides,
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm, DiscoveryLocatorQueryOverrides,
    DiscoveryMemberCandidateBatchOverrides, DiscoveryMemberOutputForm,
    DiscoveryStagePlanParamsOverrides, SeederMapInnerChainReadExpectationOverrides,
    build_discovery_declaration, build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
    build_seeder_map_inner_chain_read_expectation,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryErrorOverrides, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParamsOverrides, NonEmptyDiscoverySourceFailuresOverrides,
    SampleOpaqueDiscoveryMemberError, SampleOpaqueDiscoveryMemberErrorOverrides,
    build_discovery_error, build_non_empty_discovery_source_failures,
    build_refusal_discovery_error, build_sample_opaque_discovery_member_error,
};

use super::test::{ScriptedDiscoveryPort, ScriptedDiscoveryPortParams, poll_future_to_completion};
use super::{
    AggregateDiscoveryDepsOverrides, AggregateDiscoveryParamsOverrides,
    AggregateDiscoveryPayloadOverrides, DiscoveryMemberPortMap, aggregate_discovery,
    build_aggregate_discovery_deps, build_aggregate_discovery_params,
    build_aggregate_discovery_payload,
};

/// Covers: SW-02@v3, BRANCH-PARTIAL-SOURCE-ISOLATION-WITH-SIBLING-SUCCESS@v2
/// Contract: when all concurrent member calls finish with zero AbortStageImmediately failure and 1..MAX_CONFIGURED_DISCOVERY_SOURCES sources fail in invoke, MemberBatchReceipt, or per-source admit_peers while at least one sibling source succeeds, aggregate_discovery isolates every failed source into isolated_source_failures and returns the deduplicated stage-admitted peers of honest siblings.
/// Arrange: all five configured sources (Local failing invoke with PreEffectFailure SampleOpaqueDiscoveryMemberError sequence 44, Dht exceeding effective limit 1 with 2 candidates, Pex returning a spoofed Tracker batch header, Tracker emitting ObservedUnfiltered bogon 0.0.0.0:6881 under GlobalUnicast, and SeederMap succeeding with 1 OverlayRelay candidate alongside Some(SeederMapChainServiceForms)).
/// Act: invoke aggregate_discovery and poll its future to completion.
/// Assert: completes in 3 poll passes returning Ok with succeeded_sources == {SeederMap}, expected_object_root equal to the query root, conserved (1, 0, 0) counts, contributing_sources == {SeederMap}, 1 admitted OverlayRelay peer attributed to SeederMap, downcast_isolated_member_source recovering Local's SampleOpaqueDiscoveryMemberError (sequence 44), and isolated_source_failures equal to the expected {Local, Dht, Pex, Tracker} failure map with synthesized PreEffectFailure disposition.
#[test]
fn aggregate_discovery_isolates_unavailable_oversized_spoofed_and_bogon_sources_while_honest_seeder_map_succeeds()
 {
    // Arrange
    let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query_form),
        locators: None,
    });
    let expected_root = *query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: query_form.swarm_locator_form(),
        })
        .expect("query primary locator decodes")
        .view
        .target
        .object_root();

    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
            DiscoveryIdentifier::SeederMap,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(2),
        max_aggregated_candidates: Some(16),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let declarations = BTreeMap::from([
        (
            DiscoveryIdentifier::Local,
            build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(DiscoveryIdentifier::Local),
                accepted_query_forms: Some(BTreeSet::from([query_form])),
                ..DiscoveryDeclarationOverrides::default()
            }),
        ),
        (
            DiscoveryIdentifier::Dht,
            build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(DiscoveryIdentifier::Dht),
                accepted_query_forms: Some(BTreeSet::from([query_form])),
                max_candidates_per_query: Some(1),
                ..DiscoveryDeclarationOverrides::default()
            }),
        ),
        (
            DiscoveryIdentifier::Pex,
            build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(DiscoveryIdentifier::Pex),
                accepted_query_forms: Some(BTreeSet::from([query_form])),
                ..DiscoveryDeclarationOverrides::default()
            }),
        ),
        (
            DiscoveryIdentifier::Tracker,
            build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(DiscoveryIdentifier::Tracker),
                accepted_query_forms: Some(BTreeSet::from([query_form])),
                emission_policy: Some(CandidatePeerPolicy::ObservedUnfiltered),
                ..DiscoveryDeclarationOverrides::default()
            }),
        ),
        (
            DiscoveryIdentifier::SeederMap,
            build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(DiscoveryIdentifier::SeederMap),
                accepted_query_forms: Some(BTreeSet::from([query_form])),
                inner_service_expectation: Some(
                    DiscoveryInnerServiceExpectation::SeederMapChainLocators(
                        build_seeder_map_inner_chain_read_expectation(
                            SeederMapInnerChainReadExpectationOverrides::default(),
                        ),
                    ),
                ),
                ..DiscoveryDeclarationOverrides::default()
            }),
        ),
    ]);

    let dht_output_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let dht_cand_one =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(dht_output_form.candidate_peer_form()),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                object_root: Some(expected_root),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([1, 1, 1, 1]),
                        port: Some(6_881),
                    },
                ))),
            })),
        });
    let dht_cand_two =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(dht_output_form.candidate_peer_form()),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                object_root: Some(expected_root),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([8, 8, 8, 8]),
                        port: Some(6_882),
                    },
                ))),
            })),
        });
    let oversized_dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(dht_output_form),
            candidates: Some(vec![dht_cand_one, dht_cand_two]),
        });

    let spoofed_pex_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::Tracker,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(Vec::new()),
        });

    let tracker_raw_output_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Tracker,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let bogon_tracker_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(CandidatePeerForm::ObservedUnfiltered {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Tracker),
                object_root: Some(expected_root),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([0, 0, 0, 0]),
                        port: Some(6_881),
                    },
                ))),
            })),
        });
    let bogon_tracker_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(tracker_raw_output_form),
            candidates: Some(vec![bogon_tracker_candidate]),
        });

    let seeder_output_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::SeederMap,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_overlay_endpoint = CandidatePeerEndpoint::OverlayRelay(
        build_overlay_relay_peer_endpoint(OverlayRelayPeerEndpointOverrides::default()),
    );
    let seeder_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(seeder_output_form.candidate_peer_form()),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::SeederMap),
                object_root: Some(expected_root),
                endpoint: Some(expected_overlay_endpoint.clone()),
            })),
        });
    let seeder_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(seeder_output_form),
            candidates: Some(vec![seeder_candidate]),
        });

    let deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (
                DiscoveryIdentifier::Local,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 1,
                    outcome_factory: Box::new(|| {
                        Err(build_discovery_error(DiscoveryErrorOverrides {
                            disposition: Some(DiscoveryDisposition::PreEffectFailure),
                            member: Some(DiscoveryIdentifier::Local),
                            source: Some(Box::new(build_sample_opaque_discovery_member_error(
                                SampleOpaqueDiscoveryMemberErrorOverrides {
                                    member: Some(DiscoveryIdentifier::Local),
                                    sequence: Some(44),
                                },
                            ))),
                        }))
                    }),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Dht,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(move || Ok(oversized_dht_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Pex,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(move || Ok(spoofed_pex_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Tracker,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(move || Ok(bogon_tracker_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::SeederMap,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 2,
                    outcome_factory: Box::new(move || Ok(seeder_batch.clone())),
                })
                .into_dyn_port(),
            ),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
    let params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        declarations: Some(declarations),
        stage_plan: Some(stage_plan),
        seeder_map_chain_service: Some(Some(build_seeder_map_chain_service_forms(
            SeederMapChainServiceFormsOverrides::default(),
        ))),
    });
    let payload = build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides {
        invocation: Some(build_discovery_invocation_payload(
            DiscoveryInvocationPayloadOverrides {
                envelope: Some(DiscoveryInvocationEnvelope::Fresh(query)),
                ..DiscoveryInvocationPayloadOverrides::default()
            },
        )),
        existing_peer_set: Some(None),
    });

    // Act
    let (outcome, poll_passes) =
        poll_future_to_completion(aggregate_discovery(&deps, params, payload));

    // Assert
    assert_eq!(poll_passes, 3);
    let success =
        outcome.expect("honest SeederMap sibling succeeds despite four isolated failures");
    assert_eq!(
        success.succeeded_sources,
        BTreeSet::from([DiscoveryIdentifier::SeederMap])
    );
    assert_eq!(success.expected_object_root, expected_root);
    assert_eq!(success.newly_admitted_count, 1);
    assert_eq!(success.duplicate_count, 0);
    assert_eq!(success.capacity_dropped_count, 0);
    assert_eq!(
        success.candidate_peer_set.contributing_sources(),
        &BTreeSet::from([DiscoveryIdentifier::SeederMap])
    );
    assert_eq!(success.candidate_peer_set.candidates().len(), 1);
    let decoded_peer = success.candidate_peer_set.candidates()[0]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: success
                .candidate_peer_set
                .output_form()
                .candidate_peer_form(),
        })
        .expect("admitted SeederMap candidate decodes cleanly");
    assert_eq!(decoded_peer.view.source_id, DiscoverySourceId::SeederMap);
    assert_eq!(decoded_peer.view.endpoint, expected_overlay_endpoint);
    assert_eq!(
        success.downcast_isolated_member_source::<SampleOpaqueDiscoveryMemberError>(
            DiscoveryIdentifier::Local
        ),
        Some(&SampleOpaqueDiscoveryMemberError {
            member: DiscoveryIdentifier::Local,
            sequence: 44,
        })
    );
    let expected_isolated =
        build_non_empty_discovery_source_failures(NonEmptyDiscoverySourceFailuresOverrides {
            failures: Some(BTreeMap::from([
                (
                    DiscoveryIdentifier::Local,
                    build_discovery_error(DiscoveryErrorOverrides {
                        disposition: Some(DiscoveryDisposition::PreEffectFailure),
                        member: Some(DiscoveryIdentifier::Local),
                        source: None,
                    }),
                ),
                (
                    DiscoveryIdentifier::Dht,
                    build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(Some(DiscoveryIdentifier::Dht)),
                        detail: Some(DiscoveryRefusalDetail::Declaration(
                            DiscoveryDeclarationError::MemberBatchExceedsSourceLimit {
                                actual_count: 2,
                                max_count: 1,
                            },
                        )),
                    }),
                ),
                (
                    DiscoveryIdentifier::Pex,
                    build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(Some(DiscoveryIdentifier::Pex)),
                        detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                            identifier: DiscoveryIdentifier::Tracker,
                        }),
                    }),
                ),
                (
                    DiscoveryIdentifier::Tracker,
                    build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                        disposition: Some(DiscoveryDisposition::ValueRefusal),
                        member: Some(Some(DiscoveryIdentifier::Tracker)),
                        detail: Some(DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
                            source: DiscoveryIdentifier::Tracker,
                            required_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
                            endpoint_kind: CandidatePeerEndpointKind::Ipv4,
                            ip_reachability: Some(PeerIpReachability::Bogon),
                        }),
                    }),
                ),
            ])),
        });
    assert_eq!(success.isolated_source_failures, Some(expected_isolated));
} // aggregate_discovery_isolates_unavailable_oversized_spoofed_and_bogon_sources_while_honest_seeder_map_succeeds
