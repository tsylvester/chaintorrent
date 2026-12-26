//! Unit tests for [`super::aggregate_discovery`] clean multi-source arrival-ordered union, same-poll `DiscoveryIdentifier` tie-breaking, incremental `existing_peer_set` precedence, and `max_aggregated_candidates` conservation (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerViewOverrides, DecodeCandidatePeerParams, DecodeSwarmLocatorParams,
    DiscoverySourceId, Ipv4PeerEndpointOverrides, OverlayRelayPeerEndpointOverrides,
    SwarmCodecKind, SwarmLocatorKind, build_candidate_peer_product, build_candidate_peer_view,
    build_ipv4_peer_endpoint, build_overlay_relay_peer_endpoint,
};

use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryCandidatePeerSetOverrides,
    DiscoveryDeclarationOverrides, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatchOverrides,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParamsOverrides,
    SeederMapInnerChainReadExpectationOverrides, build_discovery_candidate_peer_set,
    build_discovery_declaration, build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
    build_seeder_map_inner_chain_read_expectation,
};

use super::test::{ScriptedDiscoveryPort, ScriptedDiscoveryPortParams, poll_future_to_completion};
use super::{
    AggregateDiscoveryDepsOverrides, AggregateDiscoveryParamsOverrides,
    AggregateDiscoveryPayloadOverrides, DiscoveryMemberPortMap, aggregate_discovery,
    build_aggregate_discovery_deps, build_aggregate_discovery_params,
    build_aggregate_discovery_payload,
};

/// Covers: SW-02@v3, BRANCH-ALL-CONFIGURED-SOURCES-CLEAN-UNION@v2
/// Contract: when every configured IDiscoveryPort::invoke future succeeds and passes MemberBatchReceipt and per-source admit_peers, aggregate_discovery unions batches in first-arrival poll completion order, breaks same-poll ties in ascending DiscoveryIdentifier order, includes 0-candidate sources in succeeded_sources, and sets isolated_source_failures to None.
/// Arrange: all five configured sources over a DeploymentCiphertext query: Local (0 candidates, 0 pending polls), Tracker (1.1.1.1:6881, 0 pending polls), Pex (overlay_endpoint + 8.8.8.8:6882, 1 pending poll), SeederMap (overlay_endpoint, 1 pending poll), and Dht (1.1.1.1:6881 + 9.9.9.9:6883, 2 pending polls).
/// Act: invoke aggregate_discovery and poll its future to completion.
/// Assert: completes in 3 poll passes with succeeded_sources equal to all 5 configured sources, isolated_source_failures equal to None, expected_object_root equal to the query root, counts equal to (4 newly admitted, 2 duplicates, 0 dropped), contributing_sources excluding 0-candidate Local ({Dht, Pex, Tracker, SeederMap}), and decoded candidates ordered [(Tracker, 1.1.1.1:6881), (Pex, overlay_endpoint), (Pex, 8.8.8.8:6882), (Dht, 9.9.9.9:6883)].
#[test]
fn aggregate_discovery_unions_clean_sources_in_arrival_order_and_breaks_same_poll_ties_deterministically()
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

    let all_five = BTreeSet::from([
        DiscoveryIdentifier::Local,
        DiscoveryIdentifier::Dht,
        DiscoveryIdentifier::Pex,
        DiscoveryIdentifier::Tracker,
        DiscoveryIdentifier::SeederMap,
    ]);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(all_five.clone()),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        max_candidates_per_source: Some(16),
        max_aggregated_candidates: Some(32),
        ..DiscoveryStagePlanParamsOverrides::default()
    });

    let mut declarations = BTreeMap::new();
    for &member in &all_five {
        let expectation = match member {
            DiscoveryIdentifier::SeederMap => {
                DiscoveryInnerServiceExpectation::SeederMapChainLocators(
                    build_seeder_map_inner_chain_read_expectation(
                        SeederMapInnerChainReadExpectationOverrides::default(),
                    ),
                )
            }
            DiscoveryIdentifier::Local
            | DiscoveryIdentifier::Dht
            | DiscoveryIdentifier::Pex
            | DiscoveryIdentifier::Tracker => DiscoveryInnerServiceExpectation::None,
        };
        declarations.insert(
            member,
            build_discovery_declaration(DiscoveryDeclarationOverrides {
                identifier: Some(member),
                accepted_query_forms: Some(BTreeSet::from([query_form])),
                inner_service_expectation: Some(expectation),
                ..DiscoveryDeclarationOverrides::default()
            }),
        );
    }

    let endpoint_shared_tracker_dht =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([1, 1, 1, 1]),
            port: Some(6_881),
        }));
    let endpoint_pex_unique =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([8, 8, 8, 8]),
            port: Some(6_882),
        }));
    let endpoint_dht_unique =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([9, 9, 9, 9]),
            port: Some(6_883),
        }));
    let endpoint_shared_pex_seeder = CandidatePeerEndpoint::OverlayRelay(
        build_overlay_relay_peer_endpoint(OverlayRelayPeerEndpointOverrides::default()),
    );

    let local_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::Local,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            candidates: Some(Vec::new()),
        });

    let tracker_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Tracker,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let tracker_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(tracker_form),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(tracker_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Tracker),
                        object_root: Some(expected_root),
                        endpoint: Some(endpoint_shared_tracker_dht.clone()),
                    })),
                },
            )]),
        });

    let pex_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Pex,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let pex_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(pex_form),
            candidates: Some(vec![
                build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                    form: Some(pex_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Pex),
                        object_root: Some(expected_root),
                        endpoint: Some(endpoint_shared_pex_seeder.clone()),
                    })),
                }),
                build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                    form: Some(pex_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Pex),
                        object_root: Some(expected_root),
                        endpoint: Some(endpoint_pex_unique.clone()),
                    })),
                }),
            ]),
        });

    let seeder_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::SeederMap,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let seeder_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(seeder_form),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(seeder_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::SeederMap),
                        object_root: Some(expected_root),
                        endpoint: Some(endpoint_shared_pex_seeder.clone()),
                    })),
                },
            )]),
        });

    let dht_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(dht_form),
            candidates: Some(vec![
                build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                    form: Some(dht_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Dht),
                        object_root: Some(expected_root),
                        endpoint: Some(endpoint_shared_tracker_dht.clone()),
                    })),
                }),
                build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                    form: Some(dht_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Dht),
                        object_root: Some(expected_root),
                        endpoint: Some(endpoint_dht_unique.clone()),
                    })),
                }),
            ]),
        });

    let deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (
                DiscoveryIdentifier::Local,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(move || Ok(local_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Dht,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 2,
                    outcome_factory: Box::new(move || Ok(dht_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Pex,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 1,
                    outcome_factory: Box::new(move || Ok(pex_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Tracker,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(move || Ok(tracker_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::SeederMap,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 1,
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
        seeder_map_chain_service: Some(None),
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
    let success = outcome.expect("all five honest configured sources succeed cleanly");
    assert_eq!(success.succeeded_sources, all_five);
    assert_eq!(success.isolated_source_failures, None);
    assert_eq!(success.expected_object_root, expected_root);
    assert_eq!(success.newly_admitted_count, 4);
    assert_eq!(success.duplicate_count, 2);
    assert_eq!(success.capacity_dropped_count, 0);
    assert_eq!(
        success.candidate_peer_set.contributing_sources(),
        &BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
            DiscoveryIdentifier::SeederMap,
        ])
    );
    let stage_candidate_form = success
        .candidate_peer_set
        .output_form()
        .candidate_peer_form();
    let decoded: Vec<(DiscoverySourceId, CandidatePeerEndpoint)> = success
        .candidate_peer_set
        .candidates()
        .iter()
        .map(|product| {
            let receipt = product
                .decode_receipt(DecodeCandidatePeerParams {
                    accepted_form: stage_candidate_form,
                })
                .expect("stage candidate decodes");
            (receipt.view.source_id, receipt.view.endpoint)
        })
        .collect();
    assert_eq!(
        decoded,
        vec![
            (DiscoverySourceId::Tracker, endpoint_shared_tracker_dht),
            (DiscoverySourceId::Pex, endpoint_shared_pex_seeder),
            (DiscoverySourceId::Pex, endpoint_pex_unique),
            (DiscoverySourceId::Dht, endpoint_dht_unique),
        ]
    );
} // aggregate_discovery_unions_clean_sources_in_arrival_order_and_breaks_same_poll_ties_deterministically

/// Covers: SW-02@v3, BRANCH-ALL-CONFIGURED-SOURCES-CLEAN-UNION@v2
/// Contract: aggregate_discovery preserves prior existing_peer_set first-arrival attribution and contributing_sources across incremental discovery waves, enforces max_aggregated_candidates while conserving newly_admitted_count + duplicate_count + capacity_dropped_count, and ignores unconfigured adapters present in deps.members.
/// Arrange: configured {Dht, Pex, Tracker} with max_aggregated_candidates == 2 plus an unconfigured Local port in deps.members, an existing_peer_set from Dht holding 1.1.1.1:6881, Pex emitting duplicate 1.1.1.1:6881 + unique 8.8.8.8:6882, and Tracker emitting unique 9.9.9.9:6883 (exceeding aggregated capacity 2) while configured Dht emits 0 new candidates.
/// Act: invoke aggregate_discovery and poll its future to completion.
/// Assert: unconfigured Local port records 0 invocations, succeeded_sources equals {Dht, Pex, Tracker}, isolated_source_failures is None, counts equal (1 newly admitted, 1 duplicate, 1 capacity dropped) summing to 3 wave candidates, contributing_sources is {Dht, Pex, Tracker}, and candidate_peer_set retains 2 peers (1.1.1.1:6881 attributed to prior Dht and 8.8.8.8:6882 attributed to Pex).
#[test]
fn aggregate_discovery_preserves_existing_peer_set_precedence_and_conserves_aggregated_capacity_counts()
 {
    // Arrange
    let payload_base =
        build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides::default());
    let DiscoveryInvocationEnvelope::Fresh(ref query) = payload_base.invocation.envelope else {
        panic!("default payload carries Fresh locator query");
    };
    let expected_root = *query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: query.query_form().swarm_locator_form(),
        })
        .expect("default primary locator decodes")
        .view
        .target
        .object_root();

    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_candidates_per_source: Some(4),
        max_aggregated_candidates: Some(2),
        ..DiscoveryStagePlanParamsOverrides::default()
    });
    let params = build_aggregate_discovery_params(AggregateDiscoveryParamsOverrides {
        stage_plan: Some(stage_plan),
        ..AggregateDiscoveryParamsOverrides::default()
    });

    let stage_output_form = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let existing_endpoint =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([1, 1, 1, 1]),
            port: Some(6_881),
        }));
    let pex_new_endpoint =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([8, 8, 8, 8]),
            port: Some(6_882),
        }));
    let tracker_overflow_endpoint =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([9, 9, 9, 9]),
            port: Some(6_883),
        }));

    let existing_peer_set =
        build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
            output_form: Some(stage_output_form),
            contributing_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(stage_output_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Dht),
                        object_root: Some(expected_root),
                        endpoint: Some(existing_endpoint.clone()),
                    })),
                },
            )]),
        });

    let dht_empty_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::Dht,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(Vec::new()),
        });
    let pex_output_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Pex,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let pex_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(pex_output_form),
            candidates: Some(vec![
                build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                    form: Some(pex_output_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Pex),
                        object_root: Some(expected_root),
                        endpoint: Some(existing_endpoint.clone()),
                    })),
                }),
                build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                    form: Some(pex_output_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Pex),
                        object_root: Some(expected_root),
                        endpoint: Some(pex_new_endpoint.clone()),
                    })),
                }),
            ]),
        });
    let tracker_output_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: DiscoveryIdentifier::Tracker,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let tracker_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(tracker_output_form),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(tracker_output_form.candidate_peer_form()),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Tracker),
                        object_root: Some(expected_root),
                        endpoint: Some(tracker_overflow_endpoint),
                    })),
                },
            )]),
        });

    let unconfigured_local_port =
        Arc::new(ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
            pending_polls: 0,
            outcome_factory: Box::new(|| {
                Ok(build_discovery_member_candidate_batch(
                    DiscoveryMemberCandidateBatchOverrides::default(),
                ))
            }),
        }));
    let deps = build_aggregate_discovery_deps(
        DiscoveryMemberPortMap::from([
            (
                DiscoveryIdentifier::Local,
                unconfigured_local_port.as_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Dht,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(move || Ok(dht_empty_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Pex,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(move || Ok(pex_batch.clone())),
                })
                .into_dyn_port(),
            ),
            (
                DiscoveryIdentifier::Tracker,
                ScriptedDiscoveryPort::new(ScriptedDiscoveryPortParams {
                    pending_polls: 0,
                    outcome_factory: Box::new(move || Ok(tracker_batch.clone())),
                })
                .into_dyn_port(),
            ),
        ]),
        AggregateDiscoveryDepsOverrides,
    );
    let payload = build_aggregate_discovery_payload(AggregateDiscoveryPayloadOverrides {
        invocation: Some(payload_base.invocation),
        existing_peer_set: Some(Some(existing_peer_set)),
    });

    // Act
    let (outcome, _) = poll_future_to_completion(aggregate_discovery(&deps, params, payload));

    // Assert
    assert_eq!(unconfigured_local_port.invocation_count(), 0);
    let success = outcome.expect("incremental discovery wave succeeds at aggregated ceiling");
    assert_eq!(
        success.succeeded_sources,
        BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
        ])
    );
    assert_eq!(success.isolated_source_failures, None);
    assert_eq!(success.newly_admitted_count, 1);
    assert_eq!(success.duplicate_count, 1);
    assert_eq!(success.capacity_dropped_count, 1);
    assert_eq!(
        success
            .newly_admitted_count
            .saturating_add(success.duplicate_count)
            .saturating_add(success.capacity_dropped_count),
        3
    );
    assert_eq!(
        success.candidate_peer_set.contributing_sources(),
        &BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
        ])
    );
    assert_eq!(success.candidate_peer_set.candidates().len(), 2);
    let first = success.candidate_peer_set.candidates()[0]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: stage_output_form.candidate_peer_form(),
        })
        .expect("first candidate decodes");
    let second = success.candidate_peer_set.candidates()[1]
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: stage_output_form.candidate_peer_form(),
        })
        .expect("second candidate decodes");
    assert_eq!(
        (first.view.source_id, first.view.endpoint),
        (DiscoverySourceId::Dht, existing_endpoint)
    );
    assert_eq!(
        (second.view.source_id, second.view.endpoint),
        (DiscoverySourceId::Pex, pex_new_endpoint)
    );
} // aggregate_discovery_preserves_existing_peer_set_precedence_and_conserves_aggregated_capacity_counts
