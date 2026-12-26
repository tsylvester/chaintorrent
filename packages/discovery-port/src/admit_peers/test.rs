//! Unit tests for [`super::admit_peers`] query-locator validation and prior `existing_peer_set` refusal branches.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerViewOverrides, DecodeCandidatePeerParams, DecodeSwarmLocatorParams,
    DiscoverySourceId, Ipv4PeerEndpointOverrides, MerkleStreamLocatorViewOverrides, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, arb_malformed_candidate_peer_product_for_form,
    arb_malformed_swarm_locator_product_for_form, build_candidate_peer_product,
    build_candidate_peer_view, build_ipv4_peer_endpoint, build_merkle_stream_locator_view,
    build_swarm_locator_product, build_swarm_locator_view,
};

use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryCandidatePeerSetOverrides,
    DiscoveryDeclarationError, DiscoveryIdentifier, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryOutputSlot, DiscoveryStagePlanParamsOverrides,
    build_discovery_candidate_peer_set, build_discovery_locator_query,
    build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParamsOverrides, build_refusal_discovery_error,
};

use super::{
    AdmitPeersDepsOverrides, AdmitPeersParamsOverrides, AdmitPeersPayloadOverrides, admit_peers,
    build_admit_peers_deps, build_admit_peers_params, build_admit_peers_payload,
};

/// Covers: SW-02@v3, BRANCH-QUERY-LOCATOR-DECODE-REFUSAL
/// Contract: when either the primary SwarmLocatorProduct or a multi-homed secondary SwarmLocatorProduct in payload.query fails decode_receipt, admit_peers halts ahead of candidate inspection with ValueRefusal (member: None) and SwarmLocators(error) unchanged.
/// Arrange: one query carrying a malformed primary BitTorrentV1RootOnly locator, and a second multi-homed query carrying a valid primary BitTorrentV1RootOnly locator followed by a mismatched-MerkleRoot secondary locator ahead of a malformed MerkleStreamRootOnly secondary locator.
/// Act: invoke admit_peers on both malformed-query payloads.
/// Assert: both calls return Err(DiscoveryError) equal to the stage-level ValueRefusal carrying the exact underlying SwarmLocatorsError and exposing a non-None Error::source().
#[test]
fn admit_peers_refuses_malformed_primary_and_secondary_query_locators() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let primary_form = query_form.swarm_locator_form();
    let secondary_form = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let mut runner = TestRunner::deterministic();
    let malformed_primary = arb_malformed_swarm_locator_product_for_form(primary_form)
        .new_tree(&mut runner)
        .expect("malformed primary locator strategy produces a sample")
        .current();
    let expected_primary_err = malformed_primary
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: primary_form,
        })
        .expect_err("malformed primary locator fails decode_receipt");
    let malformed_secondary = arb_malformed_swarm_locator_product_for_form(secondary_form)
        .new_tree(&mut runner)
        .expect("malformed secondary locator strategy produces a sample")
        .current();
    let expected_secondary_err = malformed_secondary
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: secondary_form,
        })
        .expect_err("malformed secondary locator fails decode_receipt");

    let valid_primary =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(primary_form),
            view: None,
        });
    let mismatched_root_secondary =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(secondary_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        bytes: Some([0x91_u8; MERKLE_ROOT_BYTE_LENGTH]),
                    }),
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(None),
                    }),
                )),
            })),
        });

    let primary_bad_query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query_form),
        locators: Some(vec![malformed_primary]),
    });
    let secondary_bad_query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query_form),
        locators: Some(vec![
            valid_primary,
            mismatched_root_secondary,
            malformed_secondary,
        ]),
    });

    // Act
    let primary_result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides::default()),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            query: Some(primary_bad_query),
            ..Default::default()
        }),
    );
    let secondary_result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides::default()),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            query: Some(secondary_bad_query),
            ..Default::default()
        }),
    );

    // Assert
    let expected_primary_refusal =
        build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::ValueRefusal),
            member: Some(None),
            detail: Some(DiscoveryRefusalDetail::SwarmLocators(expected_primary_err)),
        });
    let expected_secondary_refusal =
        build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::ValueRefusal),
            member: Some(None),
            detail: Some(DiscoveryRefusalDetail::SwarmLocators(
                expected_secondary_err,
            )),
        });
    let primary_err = primary_result.expect_err("malformed primary locator refuses admission");
    assert_eq!(primary_err, expected_primary_refusal);
    assert!(primary_err.source().is_some());
    let secondary_err =
        secondary_result.expect_err("malformed secondary locator refuses admission");
    assert_eq!(secondary_err, expected_secondary_refusal);
    assert!(secondary_err.source().is_some());
} // admit_peers_refuses_malformed_primary_and_secondary_query_locators

/// Covers: SW-02@v3, BRANCH-QUERY-MULTI-HOMED-ROOT-MISMATCH
/// Contract: when all multi-homed query locators decode cleanly and a secondary locator binds a different 64-byte MerkleRoot than the primary locator, admit_peers returns ValueRefusal (member: None) with QueryObjectRootMismatch { expected_root, actual_root }.
/// Arrange: primary BitTorrentV1RootOnly locator for root [0x21; 64], first secondary MerkleStreamRootOnly locator matching [0x21; 64], and second secondary MerkleStreamRootOnly locator targeting conflicting root [0x42; 64].
/// Act: invoke admit_peers with the three-locator multi-homed query.
/// Assert: returns Err(DiscoveryError) equal to stage-level ValueRefusal carrying QueryObjectRootMismatch { expected_root: [0x21; 64], actual_root: [0x42; 64] }.
#[test]
fn admit_peers_refuses_multi_homed_query_locators_with_distinct_object_roots() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let expected_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x21_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let actual_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x42_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let secondary_form = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let primary = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(query_form.swarm_locator_form()),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: expected_root,
            }),
            addressing: None,
        })),
    });
    let matching_secondary =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(secondary_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: expected_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(None),
                    }),
                )),
            })),
        });
    let conflicting_secondary =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(secondary_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: actual_root,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(None),
                    }),
                )),
            })),
        });
    let query = build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
        query_form: Some(query_form),
        locators: Some(vec![primary, matching_secondary, conflicting_secondary]),
    });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides::default()),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            query: Some(query),
            ..Default::default()
        }),
    );

    // Assert
    let expected_error =
        build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
            disposition: Some(DiscoveryDisposition::ValueRefusal),
            member: Some(None),
            detail: Some(DiscoveryRefusalDetail::QueryObjectRootMismatch {
                expected_root,
                actual_root,
            }),
        });
    assert_eq!(result, Err(expected_error));
} // admit_peers_refuses_multi_homed_query_locators_with_distinct_object_roots

/// Covers: SW-02@v3, BRANCH-EXISTING-SET-FORM-SOURCE-OR-BOUND-REFUSAL@v2
/// Contract: admit_peers checks existing_peer_set output_form, contributing_sources, and candidates().len() in exact order ahead of candidate decoding, returning StageCandidatePeerSet ReceiptFormRefusal, UnselectedIdentifier, or AggregatedCandidateCountExceedsMaximum.
/// Arrange: stage plan for {Dht} under GlobalUnicast/FieldFrame with max_aggregated_candidates = 1, paired against (1) an existing set with LocalNetwork form and unselected Pex source, (2) an existing set with matching GlobalUnicast form, contributing_sources {Dht, Pex}, and 2 candidates, and (3) an existing set with matching form, contributing_sources {Dht}, and 2 candidates.
/// Act: invoke admit_peers across all three existing-peer-set refusal cases.
/// Assert: case 1 fails with StageCandidatePeerSet ReceiptFormRefusal (member: None), case 2 fails with UnselectedIdentifier for Pex (member: Some(Pex)), and case 3 fails with Declaration(AggregatedCandidateCountExceedsMaximum { actual_count: 2, max_count: 1 }) (member: None).
#[test]
fn admit_peers_refuses_existing_peer_set_with_mismatched_form_unselected_source_or_count_over_ceiling()
 {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        max_aggregated_candidates: Some(1),
        ..Default::default()
    });
    let expected_stage_form = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let mismatched_stage_form = DiscoveryCandidatePeerSetForm::LocalNetwork {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let first_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(expected_stage_form.candidate_peer_form()),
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
    let second_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(expected_stage_form.candidate_peer_form()),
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

    let cases = [
        (
            "mismatched output_form precedes unselected contributing_sources",
            build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
                output_form: Some(mismatched_stage_form),
                contributing_sources: Some(BTreeSet::from([DiscoveryIdentifier::Pex])),
                candidates: None,
            }),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::StageCandidatePeerSet {
                        slot: DiscoveryOutputSlot::CandidatePeerSet,
                        expected_form: expected_stage_form,
                        received_form: mismatched_stage_form,
                    },
                }),
            }),
        ),
        (
            "unselected contributing_sources precedes aggregated count bound",
            build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
                output_form: Some(expected_stage_form),
                contributing_sources: Some(BTreeSet::from([
                    DiscoveryIdentifier::Dht,
                    DiscoveryIdentifier::Pex,
                ])),
                candidates: Some(vec![first_candidate.clone(), second_candidate.clone()]),
            }),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Pex)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Pex,
                }),
            }),
        ),
        (
            "existing candidate count exceeding max_aggregated_candidates",
            build_discovery_candidate_peer_set(DiscoveryCandidatePeerSetOverrides {
                output_form: Some(expected_stage_form),
                contributing_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
                candidates: Some(vec![first_candidate, second_candidate]),
            }),
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::Declaration(
                    DiscoveryDeclarationError::AggregatedCandidateCountExceedsMaximum {
                        actual_count: 2,
                        max_count: 1,
                    },
                )),
            }),
        ),
    ];

    // Act & Assert
    for (case_name, existing_set, expected_err) in cases {
        // Act
        let result = admit_peers(
            &deps,
            build_admit_peers_params(AdmitPeersParamsOverrides {
                stage_plan: Some(stage_plan.clone()),
                ..Default::default()
            }),
            build_admit_peers_payload(AdmitPeersPayloadOverrides {
                existing_peer_set: Some(Some(existing_set)),
                batches: Some(Vec::new()),
                ..Default::default()
            }),
        );

        // Assert
        assert_eq!(result, Err(expected_err), "failed case: {case_name}");
    }
} // admit_peers_refuses_existing_peer_set_with_mismatched_form_unselected_source_or_count_over_ceiling

/// Covers: SW-02@v3, BRANCH-EXISTING-SET-CANDIDATE-REFUSAL
/// Contract: when existing_peer_set passes set-level form, source, and count checks, admit_peers receipt-decodes each existing candidate and refuses malformed wire bytes (member: None), unconfigured decoded source_id (member: Some(source)), or mismatched object_root (member: Some(source)).
/// Arrange: stage plan for {Dht} under GlobalUnicast/FieldFrame, query with default CtMerkle512_4kV1 root [0x5A; 64], one valid Dht existing candidate followed in three cases by (1) a malformed CandidatePeerProduct, (2) a valid candidate tagged DiscoverySourceId::Tracker, and (3) a valid Dht candidate targeting root [0x73; 64].
/// Act: invoke admit_peers on all three existing-candidate refusal cases.
/// Assert: case 1 fails with SwarmLocators(error) and member None, case 2 fails with UnselectedIdentifier for Tracker and member Some(Tracker), and case 3 fails with CandidateObjectRootMismatch for Dht and member Some(Dht).
#[test]
fn admit_peers_refuses_existing_peer_set_with_malformed_unselected_or_wrong_root_candidate() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::GlobalUnicast),
        output_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let stage_set_form = DiscoveryCandidatePeerSetForm::GlobalUnicast {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let candidate_form = stage_set_form.candidate_peer_form();
    let expected_root = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let wrong_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0x73_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let valid_leading =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                object_root: Some(expected_root),
                ..Default::default()
            })),
        });
    let mut runner = TestRunner::deterministic();
    let malformed_existing = arb_malformed_candidate_peer_product_for_form(candidate_form)
        .new_tree(&mut runner)
        .expect("malformed candidate peer strategy produces a sample")
        .current();
    let expected_decode_err = malformed_existing
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: candidate_form,
        })
        .expect_err("malformed existing candidate fails decode_receipt");
    let unselected_source_existing =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Tracker),
                object_root: Some(expected_root),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([8, 8, 8, 8]),
                        port: Some(6_881),
                    },
                ))),
            })),
        });
    let wrong_root_existing =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                object_root: Some(wrong_root),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([9, 9, 9, 9]),
                        port: Some(6_881),
                    },
                ))),
            })),
        });

    let cases = [
        (
            "malformed existing candidate wire encoding",
            vec![valid_leading.clone(), malformed_existing],
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(None),
                detail: Some(DiscoveryRefusalDetail::SwarmLocators(expected_decode_err)),
            }),
        ),
        (
            "existing candidate carrying unconfigured DiscoverySourceId::Tracker",
            vec![valid_leading.clone(), unselected_source_existing],
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Tracker)),
                detail: Some(DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Tracker,
                }),
            }),
        ),
        (
            "existing candidate carrying wrong swarm object MerkleRoot",
            vec![valid_leading, wrong_root_existing],
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::Dht)),
                detail: Some(DiscoveryRefusalDetail::CandidateObjectRootMismatch {
                    source: DiscoveryIdentifier::Dht,
                    expected_root,
                    actual_root: wrong_root,
                }),
            }),
        ),
    ];

    // Act & Assert
    for (case_name, existing_candidates, expected_err) in cases {
        // Act
        let result = admit_peers(
            &deps,
            build_admit_peers_params(AdmitPeersParamsOverrides {
                stage_plan: Some(stage_plan.clone()),
                ..Default::default()
            }),
            build_admit_peers_payload(AdmitPeersPayloadOverrides {
                existing_peer_set: Some(Some(build_discovery_candidate_peer_set(
                    DiscoveryCandidatePeerSetOverrides {
                        output_form: Some(stage_set_form),
                        contributing_sources: Some(BTreeSet::from([DiscoveryIdentifier::Dht])),
                        candidates: Some(existing_candidates),
                    },
                ))),
                batches: Some(Vec::new()),
                ..Default::default()
            }),
        );

        // Assert
        assert_eq!(result, Err(expected_err), "failed case: {case_name}");
    }
} // admit_peers_refuses_existing_peer_set_with_malformed_unselected_or_wrong_root_candidate
