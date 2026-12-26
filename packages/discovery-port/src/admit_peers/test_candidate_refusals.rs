//! Unit tests for [`super::admit_peers`] per-candidate receipt decoding, source attribution, object-root binding, IANA bogon / reachability policy, and malformed-endpoint refusal branches.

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
    CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerForm, CandidatePeerPolicy,
    CandidatePeerProductConstructorParamsOverrides, CandidatePeerViewOverrides,
    DecodeCandidatePeerParams, DiscoverySourceId, IPV6_OCTET_LENGTH, Ipv4PeerEndpointOverrides,
    Ipv6PeerEndpointOverrides, OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpointOverrides,
    PeerIpReachability, SwarmCodecKind, SwarmLocatorsError,
    arb_malformed_candidate_peer_product_for_form, build_candidate_peer_product,
    build_candidate_peer_view, build_ipv4_peer_endpoint, build_ipv6_peer_endpoint,
    build_overlay_relay_peer_endpoint,
};

use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryMemberCandidateBatchOverrides,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParamsOverrides,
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

/// Covers: SW-02@v3, BRANCH-CANDIDATE-RECEIPT-DECODE-REFUSAL
/// Contract: when a batch passes batch-level checks and a candidate fails CandidatePeerProduct::decode_receipt, admit_peers fails closed with ValueRefusal (member: Some(source)) and SwarmLocators(error) unchanged.
/// Arrange: valid Dht batch under ObservedUnfiltered holding one valid candidate followed by one malformed CandidatePeerProduct drawn from arb_malformed_candidate_peer_product_for_form.
/// Act: invoke admit_peers with the Dht batch.
/// Assert: returns Err(DiscoveryError) equal to ValueRefusal (member: Some(Dht)) carrying SwarmLocators(expected_decode_error) and non-None Error::source().
#[test]
fn admit_peers_refuses_batch_candidate_failing_receipt_decode() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let batch_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let candidate_form = batch_form.candidate_peer_form();
    let valid_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            ..Default::default()
        });
    let mut runner = TestRunner::deterministic();
    let malformed_candidate = arb_malformed_candidate_peer_product_for_form(candidate_form)
        .new_tree(&mut runner)
        .expect("malformed candidate strategy produces sample")
        .current();
    let expected_decode_err = malformed_candidate
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: candidate_form,
        })
        .expect_err("malformed candidate fails decode_receipt");
    let batch = build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
        output_form: Some(batch_form),
        candidates: Some(vec![valid_candidate, malformed_candidate]),
    });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides::default()),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![batch]),
            ..Default::default()
        }),
    );

    // Assert
    let expected_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(Some(DiscoveryIdentifier::Dht)),
        detail: Some(DiscoveryRefusalDetail::SwarmLocators(expected_decode_err)),
    });
    let err = result.expect_err("malformed batch candidate must fail closed");
    assert_eq!(err, expected_err);
    assert!(err.source().is_some());
} // admit_peers_refuses_batch_candidate_failing_receipt_decode

/// Covers: SW-02@v3, BRANCH-CANDIDATE-SOURCE-ATTRIBUTION-MISMATCH
/// Contract: when a decoded candidate peer carries a DiscoverySourceId unequal to batch.source().source_id(), admit_peers refuses with ValueRefusal (member: Some(source)) and CandidateSourceAttributionMismatch.
/// Arrange: configured Tracker batch holding one valid Tracker-attributed candidate followed by a candidate encoded with DiscoverySourceId::Pex.
/// Act: invoke admit_peers with the spoofed-source Tracker batch.
/// Assert: returns Err(DiscoveryError) equal to ValueRefusal (member: Some(Tracker)) carrying CandidateSourceAttributionMismatch { expected_source: Tracker, actual_source_id: DiscoverySourceId::Pex }.
#[test]
fn admit_peers_refuses_batch_candidate_with_spoofed_source_attribution() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let batch_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Tracker,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let candidate_form = batch_form.candidate_peer_form();
    let honest_tracker_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Tracker),
                ..Default::default()
            })),
        });
    let spoofed_pex_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Pex),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([8, 8, 8, 8]),
                        port: Some(6_881),
                    },
                ))),
                ..Default::default()
            })),
        });
    let batch = build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
        output_form: Some(batch_form),
        candidates: Some(vec![honest_tracker_candidate, spoofed_pex_candidate]),
    });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides::default()),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![batch]),
            ..Default::default()
        }),
    );

    // Assert
    let expected_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(Some(DiscoveryIdentifier::Tracker)),
        detail: Some(DiscoveryRefusalDetail::CandidateSourceAttributionMismatch {
            expected_source: DiscoveryIdentifier::Tracker,
            actual_source_id: DiscoverySourceId::Pex,
        }),
    });
    assert_eq!(result, Err(expected_err));
} // admit_peers_refuses_batch_candidate_with_spoofed_source_attribution

/// Covers: SW-02@v3, BRANCH-CANDIDATE-OBJECT-ROOT-MISMATCH
/// Contract: when a decoded candidate peer announces a 64-byte MerkleRoot unequal to the query's authenticated expected_root, admit_peers refuses cross-swarm poisoning with CandidateObjectRootMismatch.
/// Arrange: query targeting default CtMerkle512_4kV1 root [0x5A; 64], and a configured Dht batch carrying one matching-root candidate followed by a candidate announcing root [0xA7; 64].
/// Act: invoke admit_peers with the cross-swarm Dht batch.
/// Assert: returns Err(DiscoveryError) equal to ValueRefusal (member: Some(Dht)) carrying CandidateObjectRootMismatch { source: Dht, expected_root: [0x5A; 64], actual_root: [0xA7; 64] }.
#[test]
fn admit_peers_refuses_batch_candidate_with_mismatched_object_root() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let expected_root = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let actual_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xA7_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let batch_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::Dht,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let candidate_form = CandidatePeerForm::ObservedUnfiltered {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let matching_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                object_root: Some(expected_root),
                ..Default::default()
            })),
        });
    let wrong_root_candidate =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::Dht),
                object_root: Some(actual_root),
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([8, 8, 8, 8]),
                        port: Some(6_881),
                    },
                ))),
            })),
        });
    let batch = build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
        output_form: Some(batch_form),
        candidates: Some(vec![matching_candidate, wrong_root_candidate]),
    });

    // Act
    let result = admit_peers(
        &deps,
        build_admit_peers_params(AdmitPeersParamsOverrides::default()),
        build_admit_peers_payload(AdmitPeersPayloadOverrides {
            batches: Some(vec![batch]),
            ..Default::default()
        }),
    );

    // Assert
    let expected_err = build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(Some(DiscoveryIdentifier::Dht)),
        detail: Some(DiscoveryRefusalDetail::CandidateObjectRootMismatch {
            source: DiscoveryIdentifier::Dht,
            expected_root,
            actual_root,
        }),
    });
    assert_eq!(result, Err(expected_err));
} // admit_peers_refuses_batch_candidate_with_mismatched_object_root

/// Covers: SW-02@v3, BRANCH-CANDIDATE-BOGON-OR-DISALLOWED-REACHABILITY-REFUSAL
/// Contract: admit_peers rejects IANA bogon IPv4/IPv6 sockets under LocalNetwork and GlobalUnicast policies, and rejects Loopback/PrivateOrLan sockets and syntactically valid local/LAN OverlayRelay authorities under GlobalUnicast, returning DisallowedCandidatePeerEndpoint.
/// Arrange: ObservedUnfiltered SeederMap batches paired across a table of IANA bogons (0.0.0.0, 100.64.0.1, 224.0.0.1, 255.255.255.255, ::, ::ffff:192.0.2.1, 2001:db8::1, ff02::1), disallowed PrivateOrLan/Loopback sockets (192.168.1.10, 127.0.0.1, ::1), and local OverlayRelay URI https://localhost:443, each preceded by a valid global-unicast peer.
/// Act: invoke admit_peers under the target stage policy for each row.
/// Assert: every row returns Err(DiscoveryError) equal to ValueRefusal (member: Some(SeederMap)) with DisallowedCandidatePeerEndpoint carrying exact required_policy, endpoint_kind, and ip_reachability (Some(reachability) for Ipv4/Ipv6, None for OverlayRelay).
#[test]
fn admit_peers_refuses_bogon_and_stage_disallowed_reachability_endpoints() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let batch_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::SeederMap,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let candidate_form = batch_form.candidate_peer_form();
    let valid_leading =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(candidate_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(DiscoverySourceId::SeederMap),
                ..Default::default()
            })),
        });

    let mut ipv4_mapped_v6 = [0_u8; IPV6_OCTET_LENGTH];
    ipv4_mapped_v6[10] = 0xFF;
    ipv4_mapped_v6[11] = 0xFF;
    ipv4_mapped_v6[12..16].copy_from_slice(&[192, 0, 2, 1]);

    let mut doc_v6 = [0_u8; IPV6_OCTET_LENGTH];
    doc_v6[0] = 0x20;
    doc_v6[1] = 0x01;
    doc_v6[2] = 0x0D;
    doc_v6[3] = 0xB8;
    doc_v6[15] = 0x01;

    let mut multicast_v6 = [0_u8; IPV6_OCTET_LENGTH];
    multicast_v6[0] = 0xFF;
    multicast_v6[1] = 0x02;
    multicast_v6[15] = 0x01;

    let mut loopback_v6 = [0_u8; IPV6_OCTET_LENGTH];
    loopback_v6[15] = 0x01;

    let cases = [
        (
            "unspecified IPv4 bogon 0.0.0.0 under LocalNetwork",
            DiscoveryAdmittedPeerPolicy::LocalNetwork,
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([0, 0, 0, 0]),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv4,
            Some(PeerIpReachability::Bogon),
        ),
        (
            "CGNAT IPv4 bogon 100.64.0.1 under LocalNetwork",
            DiscoveryAdmittedPeerPolicy::LocalNetwork,
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([100, 64, 0, 1]),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv4,
            Some(PeerIpReachability::Bogon),
        ),
        (
            "multicast IPv4 bogon 224.0.0.1 under GlobalUnicast",
            DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([224, 0, 0, 1]),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv4,
            Some(PeerIpReachability::Bogon),
        ),
        (
            "broadcast IPv4 bogon 255.255.255.255 under LocalNetwork",
            DiscoveryAdmittedPeerPolicy::LocalNetwork,
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([255, 255, 255, 255]),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv4,
            Some(PeerIpReachability::Bogon),
        ),
        (
            "unspecified IPv6 bogon :: under LocalNetwork",
            DiscoveryAdmittedPeerPolicy::LocalNetwork,
            CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some([0_u8; IPV6_OCTET_LENGTH]),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv6,
            Some(PeerIpReachability::Bogon),
        ),
        (
            "IPv4-mapped IPv6 bogon ::ffff:192.0.2.1 under LocalNetwork",
            DiscoveryAdmittedPeerPolicy::LocalNetwork,
            CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some(ipv4_mapped_v6),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv6,
            Some(PeerIpReachability::Bogon),
        ),
        (
            "documentation IPv6 bogon 2001:db8::1 under GlobalUnicast",
            DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some(doc_v6),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv6,
            Some(PeerIpReachability::Bogon),
        ),
        (
            "multicast IPv6 bogon ff02::1 under LocalNetwork",
            DiscoveryAdmittedPeerPolicy::LocalNetwork,
            CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some(multicast_v6),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv6,
            Some(PeerIpReachability::Bogon),
        ),
        (
            "private LAN IPv4 192.168.1.10 under GlobalUnicast",
            DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([192, 168, 1, 10]),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv4,
            Some(PeerIpReachability::PrivateOrLan),
        ),
        (
            "loopback IPv4 127.0.0.1 under GlobalUnicast",
            DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([127, 0, 0, 1]),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv4,
            Some(PeerIpReachability::Loopback),
        ),
        (
            "loopback IPv6 ::1 under GlobalUnicast",
            DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                octets: Some(loopback_v6),
                port: Some(6_881),
            })),
            CandidatePeerEndpointKind::Ipv6,
            Some(PeerIpReachability::Loopback),
        ),
        (
            "local-network OverlayRelay authority https://localhost:443 under GlobalUnicast",
            DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
                OverlayRelayPeerEndpointOverrides {
                    relay_uri: Some(String::from("https://localhost:443")),
                    ..Default::default()
                },
            )),
            CandidatePeerEndpointKind::OverlayRelay,
            None,
        ),
    ];

    // Act & Assert
    for (case_name, stage_policy, offending_endpoint, expected_kind, expected_reachability) in cases
    {
        let offending_candidate =
            build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                form: Some(candidate_form),
                view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                    source_id: Some(DiscoverySourceId::SeederMap),
                    endpoint: Some(offending_endpoint),
                    ..Default::default()
                })),
            });
        let batch =
            build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
                output_form: Some(batch_form),
                candidates: Some(vec![valid_leading.clone(), offending_candidate]),
            });
        let stage_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
            configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
            admitted_peer_policy: Some(stage_policy),
            ..Default::default()
        });
        let required_policy: CandidatePeerPolicy = stage_policy.to_candidate_peer_policy();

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
        let expected_err =
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::SeederMap)),
                detail: Some(DiscoveryRefusalDetail::DisallowedCandidatePeerEndpoint {
                    source: DiscoveryIdentifier::SeederMap,
                    required_policy,
                    endpoint_kind: expected_kind,
                    ip_reachability: expected_reachability,
                }),
            });
        assert_eq!(result, Err(expected_err), "failed case: {case_name}");
    }
} // admit_peers_refuses_bogon_and_stage_disallowed_reachability_endpoints

/// Covers: SW-02@v3, BRANCH-CANDIDATE-MALFORMED-ENDPOINT-REFUSAL
/// Contract: when a decoded candidate peer fails endpoint policy validation due to port 0, all-zero 64-byte OverlayRelay endpoint_id, or syntactically malformed / bogon-host OverlayRelay URI (also rejected by LocalNetworkAdmitted), admit_peers surfaces SwarmLocators(error) intact without rewriting it into DisallowedCandidatePeerEndpoint.
/// Arrange: ObservedUnfiltered SeederMap batches under GlobalUnicast across (1) IPv4 port 0, (2) IPv6 port 0, (3) all-zero 64-byte OverlayRelay endpoint_id, (4) http:// scheme OverlayRelay URI, and (5) bogon IPv4 literal https://0.0.0.0:443 OverlayRelay URI.
/// Act: invoke admit_peers on each malformed-endpoint batch.
/// Assert: every case returns Err(DiscoveryError) equal to ValueRefusal (member: Some(SeederMap)) carrying SwarmLocators(exact_error) intact with non-None Error::source().
#[test]
fn admit_peers_surfaces_malformed_port_zero_all_zero_overlay_and_invalid_uri_errors_intact() {
    // Arrange
    let deps = build_admit_peers_deps(AdmitPeersDepsOverrides);
    let batch_form = DiscoveryMemberOutputForm::ObservedUnfiltered {
        source: DiscoveryIdentifier::SeederMap,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let candidate_form = batch_form.candidate_peer_form();
    let bad_scheme_uri = String::from("http://relay.chaintorrent.example:80");
    let bogon_host_uri = String::from("https://0.0.0.0:443");

    let cases = [
        (
            "IPv4 socket with port 0",
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                octets: Some([1, 1, 1, 1]),
                port: Some(0),
            })),
            SwarmLocatorsError::ZeroPeerPort,
        ),
        (
            "IPv6 socket with port 0",
            CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                port: Some(0),
                ..Default::default()
            })),
            SwarmLocatorsError::ZeroPeerPort,
        ),
        (
            "OverlayRelay with all-zero 64-byte endpoint_id",
            CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
                OverlayRelayPeerEndpointOverrides {
                    endpoint_id: Some([0_u8; OVERLAY_ENDPOINT_ID_BYTES]),
                    ..Default::default()
                },
            )),
            SwarmLocatorsError::AllZeroOverlayEndpointId,
        ),
        (
            "OverlayRelay with disallowed http:// scheme",
            CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
                OverlayRelayPeerEndpointOverrides {
                    relay_uri: Some(bad_scheme_uri.clone()),
                    ..Default::default()
                },
            )),
            SwarmLocatorsError::InvalidOverlayRelayUri {
                byte_length: bad_scheme_uri.len(),
            },
        ),
        (
            "OverlayRelay with bogon IPv4 literal host under GlobalUnicast",
            CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
                OverlayRelayPeerEndpointOverrides {
                    relay_uri: Some(bogon_host_uri.clone()),
                    ..Default::default()
                },
            )),
            SwarmLocatorsError::InvalidOverlayRelayUri {
                byte_length: bogon_host_uri.len(),
            },
        ),
    ];

    // Act & Assert
    for (case_name, endpoint, expected_swarm_error) in cases {
        let candidate =
            build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
                form: Some(candidate_form),
                view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                    source_id: Some(DiscoverySourceId::SeederMap),
                    endpoint: Some(endpoint),
                    ..Default::default()
                })),
            });
        let batch =
            build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
                output_form: Some(batch_form),
                candidates: Some(vec![candidate]),
            });

        // Act
        let result = admit_peers(
            &deps,
            build_admit_peers_params(AdmitPeersParamsOverrides::default()),
            build_admit_peers_payload(AdmitPeersPayloadOverrides {
                batches: Some(vec![batch]),
                ..Default::default()
            }),
        );

        // Assert
        let expected_err =
            build_refusal_discovery_error(DiscoveryRefusalDetailErrorParamsOverrides {
                disposition: Some(DiscoveryDisposition::ValueRefusal),
                member: Some(Some(DiscoveryIdentifier::SeederMap)),
                detail: Some(DiscoveryRefusalDetail::SwarmLocators(expected_swarm_error)),
            });
        let err = result.expect_err("malformed endpoint must fail closed");
        assert_eq!(err, expected_err, "failed case: {case_name}");
        assert!(
            err.source().is_some(),
            "missing Error::source() on {case_name}"
        );
    }
} // admit_peers_surfaces_malformed_port_zero_all_zero_overlay_and_invalid_uri_errors_intact
