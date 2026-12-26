//! Unit tests for [`super::admit_peers`] first-arrival `(object_root, endpoint)` deduplication, aggregated capacity-bounded retention, and trailing fail-closed validation.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerForm, CandidatePeerPolicy,
    CandidatePeerProductConstructorParamsOverrides, CandidatePeerViewOverrides,
    DecodeCandidatePeerParams, DiscoverySourceId, Ipv4PeerEndpointOverrides, PeerIpReachability,
    SwarmCodecKind, build_candidate_peer_product, build_candidate_peer_view,
    build_ipv4_peer_endpoint,
};

use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryCandidatePeerSetOverrides,
    DiscoveryIdentifier, DiscoveryMemberCandidateBatchOverrides, DiscoveryMemberOutputForm,
    DiscoveryStagePlanParamsOverrides, build_discovery_candidate_peer_set,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParamsOverrides,
    build_refusal_discovery_error,
};

use super::{
    AdmitPeersDepsOverrides, AdmitPeersParamsOverrides, AdmitPeersPayloadOverrides, admit_peers,
    build_admit_peers_deps, build_admit_peers_params, build_admit_peers_payload,
};

/// Covers: SW-02@v3, BRANCH-FIRST-ARRIVAL-DUPLICATE-SUPPRESSED
/// Contract: admit_peers suppresses repeated (object_root, endpoint) observations across existing_peer_set, earlier batches, and earlier entries in the same batch in first-arrival order, retaining the first-arriving CandidatePeerProduct and source_id while recording every non-empty validated batch's DiscoveryIdentifier in contributing_sources.
/// Arrange: stage plan for {Local, Dht, Pex, Tracker} under GlobalUnicast/FieldFrame; existing_peer_set from Local holding [1.1.1.1:6881, 1.1.1.1:6881]; Dht batch holding [1.1.1.1:6881, 8.8.8.8:6881, 8.8.8.8:6881]; Pex batch holding [8.8.8.8:6881, 9.9.9.9:6881]; and Tracker batch holding only [1.1.1.1:6881].
/// Act: invoke admit_peers with the existing set and three batches.
/// Assert: candidate_peer_set contains [1.1.1.1:6881 (Local), 8.8.8.8:6881 (Dht), 9.9.9.9:6881 (Pex)] in exact first-arrival order, newly_admitted_count == 2, duplicate_count == 4, capacity_dropped_count == 0, and contributing_sources == {Local, Dht, Pex, Tracker}.
#[test]
fn admit_peers_suppresses_duplicates_in_first_arrival_order_across_existing_set_and_batches() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let stage_set_form = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let raw_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let ep_one = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
        octets: Some([1, 1, 1, 1]),
        port: Some(6_881),
    }));
    let ep_eight =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([8, 8, 8, 8]),
            port: Some(6_881),
        }));
    let ep_nine =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([9, 9, 9, 9]),
            port: Some(6_881),
        }));

    let local_existing =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(stage_set_form.candidate_peer_form()),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Local),
                endpoint: Some(ep_one.clone()),
                ..Default::default()
            })),
        });
    let existing_set = build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
        output_form: Some(stage_set_form),
        contributing_sources: Some(BTreeSet::from([DiscoveryIdentifier::Local])),
        candidates: Some(vec![local_existing.clone(), local_existing]),
    });

    let dht_dup_existing =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                endpoint: Some(ep_one.clone()),
                ..Default::default()
            })),
        });
    let dht_eight = build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
        form: Some(raw_form),
        view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
            source_id: Some(DiscoverySourceId::Dht),
            endpoint: Some(ep_eight.clone()),
            ..Default::default()
        })),
    });
    let dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Dht,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(vec![dht_dup_existing, dht_eight.clone(), dht_eight]),
        });

    let pex_dup_eight =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Pex),
                endpoint: Some(ep_eight.clone()),
                ..Default::default()
            })),
        });
    let pex_nine = build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
        form: Some(raw_form),
        view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
            source_id: Some(DiscoverySourceId::Pex),
            endpoint: Some(ep_nine.clone()),
            ..Default::default()
        })),
    });
    let pex_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Pex,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(vec![pex_dup_eight, pex_nine]),
        });

    let tracker_dup_only =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Tracker),
                endpoint: Some(ep_one.clone()),
                ..Default::default()
            })),
        });
    let tracker_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Tracker,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(vec![tracker_dup_only]),
        });

    // Act
    let outcome = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides {
            stage_plan: Some(stage_plan),
            ..Default::default()
        }),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            existing_peer_set: Some(Some(existing_set)),
            batches: Some(vec![dht_batch, pex_batch, tracker_batch]),
            ..Default::default()
        }),
    )
    .expect("valid duplicate-bearing batches must succeed");

    // Assert
    assert_eq!(outcome.newly_admitted_count, 2);
    assert_eq!(outcome.duplicate_count, 4);
    assert_eq!(outcome.capacity_dropped_count, 0);
    assert_eq!(
        outcome.candidate_peer_set.contributing_sources(),
        &BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
            DiscoveryIdentifier::Tracker,
        ])
    );
    let admitted = outcome.candidate_peer_set.candidates();
    assert_eq!(admitted.len(), 3);
    let accepted_form = stage_set_form.candidate_peer_form();
    let v0 = admitted[0]
        .decode_receipt(DecodeCandidatePeerParams { accepted_form })
        .expect("first candidate decodes")
        .view;
    let v1 = admitted[1]
        .decode_receipt(DecodeCandidatePeerParams { accepted_form })
        .expect("second candidate decodes")
        .view;
    let v2 = admitted[2]
        .decode_receipt(DecodeCandidatePeerParams { accepted_form })
        .expect("third candidate decodes")
        .view;
    assert_eq!(
        (v0.source_id, v0.endpoint),
        (DiscoverySourceId::Local, ep_one)
    );
    assert_eq!(
        (v1.source_id, v1.endpoint),
        (DiscoverySourceId::Dht, ep_eight)
    );
    assert_eq!(
        (v2.source_id, v2.endpoint),
        (DiscoverySourceId::Pex, ep_nine)
    );
} // admit_peers_suppresses_duplicates_in_first_arrival_order_across_existing_set_and_batches

/// Covers: SW-02@v3, BRANCH-AGGREGATED-CAPACITY-BOUNDED-RETENTION@v2
/// Contract: when validated non-duplicate candidates arrive at admitted_candidates.len() == max_aggregated_candidates, admit_peers inserts their deduplication keys into seen_keys, increments capacity_dropped_count once per distinct overflowed endpoint, counts subsequent sightings of an overflowed endpoint in duplicate_count, and records non-empty overflowed sources in contributing_sources.
/// Arrange: stage plan for {Local, Dht, Pex} with max_aggregated_candidates = 2; existing_peer_set from Local holding [1.1.1.1:6881]; Dht batch holding [8.8.8.8:6881, 9.9.9.9:6881]; and Pex batch holding [9.9.9.9:6881, 1.0.0.1:6881].
/// Act: invoke admit_peers across the existing set and two batches (4 total batch candidates).
/// Assert: candidate_peer_set.candidates().len() == 2 ([1.1.1.1:6881, 8.8.8.8:6881]), newly_admitted_count == 1, duplicate_count == 1 (second sighting of overflowed 9.9.9.9:6881), capacity_dropped_count == 2 (9.9.9.9:6881 and 1.0.0.1:6881), conservation holds (1 + 1 + 2 == 4), and contributing_sources == {Local, Dht, Pex}.
#[test]
fn admit_peers_bounds_retained_candidates_at_max_aggregated_capacity_without_double_counting_duplicates()
 {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_aggregated_candidates: Some(2),
        ..Default::default()
    });
    let stage_set_form = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let raw_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let existing_set = build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
        output_form: Some(stage_set_form),
        contributing_sources: Some(BTreeSet::from([DiscoveryIdentifier::Local])),
        candidates: Some(vec![build_candidate_peer_product(
            CandidatePeerProductConstructorParamsOverrides {
                form: Some(stage_set_form.candidate_peer_form()),
                view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                    source_id: Some(DiscoverySourceId::Local),
                    endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                        Ipv4PeerEndpointOverrides {
                            octets: Some([1, 1, 1, 1]),
                            port: Some(6_881),
                        },
                    ))),
                    ..Default::default()
                })),
            },
        )]),
    });

    let dht_admitted =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([8, 8, 8, 8]),
                        port: Some(6_881),
                    },
                ))),
                ..Default::default()
            })),
        });
    let dht_overflow_nine =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([9, 9, 9, 9]),
                        port: Some(6_881),
                    },
                ))),
                ..Default::default()
            })),
        });
    let dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Dht,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(vec![dht_admitted, dht_overflow_nine]),
        });

    let pex_repeat_overflow_nine =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Pex),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([9, 9, 9, 9]),
                        port: Some(6_881),
                    },
                ))),
                ..Default::default()
            })),
        });
    let pex_overflow_one_zero =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Pex),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([1, 0, 0, 1]),
                        port: Some(6_881),
                    },
                ))),
                ..Default::default()
            })),
        });
    let pex_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Pex,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(vec![pex_repeat_overflow_nine, pex_overflow_one_zero]),
        });

    // Act
    let outcome = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides {
            stage_plan: Some(stage_plan),
            ..Default::default()
        }),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            existing_peer_set: Some(Some(existing_set)),
            batches: Some(vec![dht_batch, pex_batch]),
            ..Default::default()
        }),
    )
    .expect("bounded overflow of valid non-authoritative candidates must succeed");

    // Assert
    let retained_candidates = outcome.candidate_peer_set.candidates();
    assert_eq!(retained_candidates.len(), 2);
    let accepted_form = stage_set_form.candidate_peer_form();
    let retained_endpoints: Vec<CandidatePeerEndpoint> = retained_candidates
        .iter()
        .map(|product| {
            product
                .decode_receipt(DecodeCandidatePeerParams { accepted_form })
                .expect("retained candidate decodes under stage form")
                .view
                .endpoint
        })
        .collect();
    assert_eq!(
        retained_endpoints,
        vec![
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([1, 1, 1, 1]),
                port: Some(6_881),
            })),
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([8, 8, 8, 8]),
                port: Some(6_881),
            })),
        ]
    );
    assert_eq!(outcome.newly_admitted_count, 1);
    assert_eq!(outcome.duplicate_count, 1);
    assert_eq!(outcome.capacity_dropped_count, 2);
    assert_eq!(
        outcome
            .newly_admitted_count
            .checked_add(outcome.duplicate_count)
            .and_then(|sum| sum.checked_add(outcome.capacity_dropped_count)),
        Some(4)
    );
    assert_eq!(
        outcome.candidate_peer_set.contributing_sources(),
        &BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Pex,
        ])
    );
} // admit_peers_bounds_retained_candidates_at_max_aggregated_capacity_without_double_counting_duplicates

/// Covers: SW-02@v3, BRANCH-AGGREGATED-CAPACITY-BOUNDED-RETENTION@v2, BRANCH-CANDIDATE-BOGON-OR-DISALLOWED-REACHABILITY-REFUSAL
/// Contract: after reaching max_aggregated_candidates and omitting overflowed valid candidates, admit_peers continues validating all trailing candidates in payload.batches so a trailing bogon still fails closed.
/// Arrange: stage plan for {Dht} under GlobalUnicast with max_aggregated_candidates = 1, and an ObservedUnfiltered Dht batch holding [1.1.1.1:6881 (fills slot 1), 8.8.8.8:6881 (overflowed valid), 0.0.0.0:6881 (trailing bogon)].
/// Act: invoke admit_peers with the 3-candidate Dht batch.
/// Assert: returns Err(DiscoveryError) equal to ValueRefusal (member: Some(Dht)) with DisallowedCandidatePeerEndpoint { source: Dht, required_policy: GlobalUnicastAdmitted, endpoint_kind: Ipv4, ip_reachability: Some(Bogon) }.
#[test]
fn admit_peers_validates_trailing_candidates_after_aggregated_capacity_and_fails_closed_on_bogon() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        max_aggregated_candidates: Some(1),
        ..Default::default()
    });
    let raw_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let c1 = build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
        form: Some(raw_form),
        view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
            source_id: Some(DiscoverySourceId::Dht),
            endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                Ipv4PeerEndpointOverrides {
                    octets: Some([1, 1, 1, 1]),
                    port: Some(6_881),
                },
            ))),
            ..Default::default()
        })),
    });
    let c2_overflow =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([8, 8, 8, 8]),
                        port: Some(6_881),
                    },
                ))),
                ..Default::default()
            })),
        });
    let c3_trailing_bogon =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(raw_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([0, 0, 0, 0]),
                        port: Some(6_881),
                    },
                ))),
                ..Default::default()
            })),
        });
    let batch = build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
        output_form: Some(DiscoveryMemberOutputForm::ObservedUnfiltered {
            source: DiscoveryIdentifier::Dht,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }),
        candidates: Some(vec![c1, c2_overflow, c3_trailing_bogon]),
    });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides {
            stage_plan: Some(stage_plan),
            ..Default::default()
        }),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![batch]),
            ..Default::default()
        }),
    );

    // Assert
    let expected_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(Some(DiscoveryIdentifier::Dht)),
        detail: Some(DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
            source: DiscoveryIdentifier::Dht,
            required_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            endpoint_kind: CandidatePeerEndpointKind::Ipv4,
            ip_reachability: Some(PeerIpReachability::Bogon),
        }),
    });
    assert_eq!(result, Err(expected_err));
} // admit_peers_validates_trailing_candidates_after_aggregated_capacity_and_fails_closed_on_bogon
