//! Unit tests for [`CandidatePeerView::deduplication_key`] and [`CandidatePeerProduct`] form encoding and
//! receipt-decoder conformance checks.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::mock_malformed::{encode_v1_raw_frame_for_codec, prepend_v1_version_byte};
use super::{
    CandidatePeerDeduplicationKeyOverrides, CandidatePeerEndpoint, CandidatePeerEndpointKind,
    CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct,
    CandidatePeerProductConstructorParamsOverrides, CandidatePeerViewOverrides,
    DecodeCandidatePeerParamsOverrides, DiscoverySourceId, Ipv4PeerEndpointOverrides,
    Ipv6PeerEndpointOverrides, MAX_CANDIDATE_PEER_ENCODED_BYTES, OVERLAY_ENDPOINT_ID_BYTES,
    OverlayRelayPeerEndpointOverrides, PeerIpReachability, SwarmCodecKind, SwarmLocatorDomain,
    SwarmLocatorEncodingVersion, SwarmLocatorsError, build_candidate_peer_deduplication_key,
    build_candidate_peer_product, build_candidate_peer_product_constructor_params,
    build_candidate_peer_view, build_decode_candidate_peer_params, build_ipv4_peer_endpoint,
    build_ipv6_peer_endpoint, build_overlay_relay_peer_endpoint,
};

/// Covers: SW-02@v2, BRANCH-CANDIDATE-PEER-DEDUPLICATION-KEY
/// Contract: CandidatePeerView::deduplication_key pairs (object_root, endpoint) while omitting DiscoverySourceId so identical peers across concurrent discovery sources collapse to one key.
/// Arrange: CandidatePeerView fixtures sharing (object_root, endpoint) across all five DiscoverySourceId tags plus two counterfactual views varying object_root and endpoint.
/// Act: compute deduplication_key() on every view.
/// Assert: all five source-varied views produce the exact expected CandidatePeerDeduplicationKey and both counterfactual views produce distinct keys.
#[test]
fn candidate_peer_view_deduplication_key_collapses_sources_and_separates_roots_and_endpoints() {
    // Arrange
    let root_a = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
        ..Default::default()
    });
    let root_b = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x22_u8; MERKLE_ROOT_BYTE_LENGTH]),
        ..Default::default()
    });
    let endpoint_a =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([1, 1, 1, 1]),
            port: Some(6_881),
        }));
    let endpoint_b =
        CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
            octets: Some([1, 1, 1, 1]),
            port: Some(6_882),
        }));
    let expected_key =
        build_candidate_peer_deduplication_key(CandidatePeerDeduplicationKeyOverrides {
            object_root: Some(root_a),
            endpoint: Some(endpoint_a.clone()),
        });
    let diff_root_view = build_candidate_peer_view(CandidatePeerViewOverrides {
        source_id: Some(DiscoverySourceId::Dht),
        object_root: Some(root_b),
        endpoint: Some(endpoint_a.clone()),
    });
    let diff_endpoint_view = build_candidate_peer_view(CandidatePeerViewOverrides {
        source_id: Some(DiscoverySourceId::Dht),
        object_root: Some(root_a),
        endpoint: Some(endpoint_b),
    });

    // Act
    let keys_by_source: Vec<_> = DiscoverySourceId::ALL
        .into_iter()
        .map(|source_id| {
            build_candidate_peer_view(CandidatePeerViewOverrides {
                source_id: Some(source_id),
                object_root: Some(root_a),
                endpoint: Some(endpoint_a.clone()),
            })
            .deduplication_key()
        })
        .collect();
    let diff_root_key = diff_root_view.deduplication_key();
    let diff_endpoint_key = diff_endpoint_view.deduplication_key();

    // Assert
    for key in keys_by_source {
        assert_eq!(key, expected_key);
    }
    assert_ne!(diff_root_key, expected_key);
    assert_ne!(diff_endpoint_key, expected_key);
} // candidate_peer_view_deduplication_key_collapses_sources_and_separates_roots_and_endpoints

/// Covers: SW-02@v2, XA-01@v2, BRANCH-CANDIDATE-PEER-ENCODE-SCHEME-MISMATCH, BRANCH-CANDIDATE-PEER-ENCODE-POLICY-REFUSAL, BRANCH-CANDIDATE-PEER-ENCODE-SUCCESS@v2, BRANCH-CANDIDATE-PEER-DECODE-SUCCESS@v2, BRANCH-CANDIDATE-PEER-DECODE-FORM-MISMATCH, BRANCH-CANDIDATE-PEER-DECODE-EMPTY-ENCODING, BRANCH-CANDIDATE-PEER-DECODE-UNSUPPORTED-VERSION, BRANCH-CANDIDATE-PEER-DECODE-CODEC-REFUSAL@v2
/// Contract: CandidatePeerProduct refuses scheme and policy mismatches on try_new, round-trips Ipv4/Ipv6/OverlayRelay across all 12 closed forms under V1-prefixed framing, and refuses mismatched accepted_form, empty encodings, unsupported encoding versions, and V1-prefixed truncated wire payloads on decode_receipt.
/// Arrange: scheme-mismatched and policy-violating constructor params, valid Ipv4/Ipv6/OverlayRelay views across all 12 CandidatePeerForm::ALL variants, and form-mismatched, empty, bad-version, and V1-truncated decode fixtures.
/// Act: invoke try_new and decode_receipt across valid and invalid fixtures.
/// Assert: scheme mismatch returns CandidatePeerSchemeMismatch, policy violation returns DisallowedPeerIpReachability and ZeroPeerPort, all 12 forms emit leading V1 wire code 1 within MAX_CANDIDATE_PEER_ENCODED_BYTES and round-trip Ipv4/Ipv6/OverlayRelay views, form mismatch returns CandidatePeerFormMismatch, empty bytes return EmptyCanonicalEncoding, bad versions return UnsupportedEncodingVersion, and truncated V1 wire returns CanonicalCodec.
#[test]
fn candidate_peer_product_enforces_scheme_and_policy_and_round_trips_all_12_forms() {
    // Arrange
    let global_form = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let scheme_mismatch = build_candidate_peer_product_constructor_params(
        CandidatePeerProductConstructorParamsOverrides {
            form: Some(global_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                object_root: Some(bao_root),
                ..Default::default()
            })),
        },
    );
    let lan_under_global = build_candidate_peer_product_constructor_params(
        CandidatePeerProductConstructorParamsOverrides {
            form: Some(global_form),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                    Ipv4PeerEndpointOverrides {
                        octets: Some([10, 0, 0, 5]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })),
        },
    );
    let zero_port_under_local = build_candidate_peer_product_constructor_params(
        CandidatePeerProductConstructorParamsOverrides {
            form: Some(CandidatePeerForm::LocalNetworkAdmitted {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                endpoint: Some(CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(
                    Ipv6PeerEndpointOverrides {
                        port: Some(0),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })),
        },
    );

    let forms = CandidatePeerForm::ALL;
    let first_form = forms[0];
    let second_form = forms[1];
    let empty_peer = CandidatePeerProduct {
        form: first_form,
        canonical_bytes: Vec::new(),
    };
    let zero_ver_peer = CandidatePeerProduct {
        form: first_form,
        canonical_bytes: vec![0_u8],
    };
    let future_ver_peer = CandidatePeerProduct {
        form: first_form,
        canonical_bytes: vec![2_u8, 0xBB_u8],
    };
    let truncated_peer = CandidatePeerProduct {
        form: first_form,
        canonical_bytes: prepend_v1_version_byte(vec![0x00_u8]),
    };

    // Act
    let r_scheme = CandidatePeerProduct::try_new(scheme_mismatch);
    let r_lan = CandidatePeerProduct::try_new(lan_under_global);
    let r_zero_port = CandidatePeerProduct::try_new(zero_port_under_local);

    for form in forms {
        let root = build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(form.scheme_id()),
            bytes: None,
        });
        let endpoints = [
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                Ipv4PeerEndpointOverrides::default(),
            )),
            CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(
                Ipv6PeerEndpointOverrides::default(),
            )),
            CandidatePeerEndpoint::OverlayRelay(build_overlay_relay_peer_endpoint(
                OverlayRelayPeerEndpointOverrides::default(),
            )),
        ];
        for endpoint in endpoints {
            let params = build_candidate_peer_product_constructor_params(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(form),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::Tracker),
                        object_root: Some(root),
                        endpoint: Some(endpoint),
                    })),
                },
            );
            let product = CandidatePeerProduct::try_new(params.clone())
                .expect("valid candidate peer encodes");
            let decoded = product
                .decode_receipt(build_decode_candidate_peer_params(
                    DecodeCandidatePeerParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .expect("valid candidate peer decodes");
            assert_eq!(product.form(), form);
            assert_eq!(
                product.canonical_bytes.first().copied(),
                Some(SwarmLocatorEncodingVersion::V1.wire_code())
            );
            assert!(product.canonical_bytes.len() <= MAX_CANDIDATE_PEER_ENCODED_BYTES);
            assert_eq!(decoded.view, params.view);
        }
    }

    let first_decode_params =
        build_decode_candidate_peer_params(DecodeCandidatePeerParamsOverrides {
            accepted_form: Some(first_form),
        });
    let r_form_mismatch =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(first_form),
            view: None,
        })
        .decode_receipt(build_decode_candidate_peer_params(
            DecodeCandidatePeerParamsOverrides {
                accepted_form: Some(second_form),
            },
        ));
    let r_empty = empty_peer.decode_receipt(first_decode_params);
    let r_zero_ver = zero_ver_peer.decode_receipt(first_decode_params);
    let r_future_ver = future_ver_peer.decode_receipt(first_decode_params);
    let r_truncated = truncated_peer.decode_receipt(first_decode_params);

    // Assert
    assert_eq!(
        r_scheme,
        Err(SwarmLocatorsError::CandidatePeerSchemeMismatch {
            expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        r_lan,
        Err(SwarmLocatorsError::DisallowedPeerIpReachability {
            policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            actual_reachability: PeerIpReachability::PrivateOrLan,
        })
    );
    assert_eq!(r_zero_port, Err(SwarmLocatorsError::ZeroPeerPort));
    assert_eq!(
        r_form_mismatch,
        Err(SwarmLocatorsError::CandidatePeerFormMismatch {
            expected_form: second_form,
            actual_form: first_form,
        })
    );
    assert_eq!(r_empty, Err(SwarmLocatorsError::EmptyCanonicalEncoding));
    assert_eq!(
        r_zero_ver,
        Err(SwarmLocatorsError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        r_future_ver,
        Err(SwarmLocatorsError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );
    assert_eq!(
        r_truncated,
        Err(SwarmLocatorsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 2,
                actual_bytes: 1,
            }
        ))
    );
} // candidate_peer_product_enforces_scheme_and_policy_and_round_trips_all_12_forms

/// Covers: SW-02@v2, XA-01@v2, BRANCH-CANDIDATE-PEER-DECODE-HEADER-ENDPOINT-OR-POLICY-REFUSAL@v2
/// Contract: CandidatePeerProduct::decode_receipt refuses unknown/mismatched wire codes (delegating scheme_id wire-code admission to CommitmentSchemeId::try_from_wire_code), zero MerkleRoot, non-zero OverlayRelay port, wrong endpoint byte widths, invalid UTF-8 OverlayRelay URIs, and out-of-policy endpoints.
/// Arrange: V1-prefixed schema-conforming corrupted FieldFrame CandidatePeerProduct wrappers targeting each header, scheme_id, root, port-sentinel, payload-width, UTF-8, and policy refusal.
/// Act: invoke decode_receipt against each wrapper's declared accepted_form.
/// Assert: returns exact UnknownWireCode, MerkleCommitment(UnknownCommitmentSchemeWireCode), EncodedHeaderTagMismatch, MerkleCommitment(AllZeroMerkleRoot), NonZeroOverlayRelayPort, InvalidEndpointPayloadLength, InvalidOverlayRelayUri, and DisallowedPeerIpReachability errors.
#[test]
fn candidate_peer_product_decode_receipt_refuses_corrupt_headers_endpoint_widths_overlay_ports_and_policies()
 {
    // Arrange
    let form = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let schema = form.schema().expect("candidate peer schema");
    let p_code = CandidatePeerPolicy::GlobalUnicastAdmitted.wire_code();
    let s_code = CommitmentSchemeId::CtMerkle512_4kV1.wire_code();
    let src_code = DiscoverySourceId::Dht.wire_code();
    let root_bytes = [0x55_u8; MERKLE_ROOT_BYTE_LENGTH];

    let unknown_source = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(0_u8),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::Ipv4.wire_code()),
                FieldValue::Uint16(6_881),
                FieldValue::Bytes(vec![1, 1, 1, 1]),
            ],
        ),
    };
    let unknown_scheme = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(99_u8),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::Ipv4.wire_code()),
                FieldValue::Uint16(6_881),
                FieldValue::Bytes(vec![1, 1, 1, 1]),
            ],
        ),
    };
    let mismatched_header = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(CandidatePeerPolicy::ObservedUnfiltered.wire_code()),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::Ipv4.wire_code()),
                FieldValue::Uint16(6_881),
                FieldValue::Bytes(vec![1, 1, 1, 1]),
            ],
        ),
    };
    let zero_root = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64([0_u8; MERKLE_ROOT_BYTE_LENGTH]),
                FieldValue::Uint8(CandidatePeerEndpointKind::Ipv4.wire_code()),
                FieldValue::Uint16(6_881),
                FieldValue::Bytes(vec![1, 1, 1, 1]),
            ],
        ),
    };
    let mut valid_ov_payload = vec![0x42_u8; OVERLAY_ENDPOINT_ID_BYTES];
    valid_ov_payload.extend_from_slice(b"iroh://a.b");
    let non_zero_ov_port = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::OverlayRelay.wire_code()),
                FieldValue::Uint16(443),
                FieldValue::Bytes(valid_ov_payload),
            ],
        ),
    };
    let bad_ipv4_len = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::Ipv4.wire_code()),
                FieldValue::Uint16(6_881),
                FieldValue::Bytes(vec![1, 1, 1, 1, 1]),
            ],
        ),
    };
    let bad_ipv6_len = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::Ipv6.wire_code()),
                FieldValue::Uint16(6_881),
                FieldValue::Bytes(vec![1, 1, 1, 1]),
            ],
        ),
    };
    let bad_overlay_len = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::OverlayRelay.wire_code()),
                FieldValue::Uint16(0),
                FieldValue::Bytes(vec![0x42_u8; OVERLAY_ENDPOINT_ID_BYTES]),
            ],
        ),
    };
    let mut bad_utf8_ov_payload = vec![0x42_u8; OVERLAY_ENDPOINT_ID_BYTES];
    bad_utf8_ov_payload.extend_from_slice(&[0xFF_u8; 10]);
    let bad_utf8_ov = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::OverlayRelay.wire_code()),
                FieldValue::Uint16(0),
                FieldValue::Bytes(bad_utf8_ov_payload),
            ],
        ),
    };
    let private_ip_under_global = CandidatePeerProduct {
        form,
        canonical_bytes: encode_v1_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &schema,
            vec![
                FieldValue::Uint8(p_code),
                FieldValue::Uint8(s_code),
                FieldValue::Uint8(src_code),
                FieldValue::Bytes64(root_bytes),
                FieldValue::Uint8(CandidatePeerEndpointKind::Ipv4.wire_code()),
                FieldValue::Uint16(6_881),
                FieldValue::Bytes(vec![192, 168, 0, 1]),
            ],
        ),
    };
    let decode_params = build_decode_candidate_peer_params(DecodeCandidatePeerParamsOverrides {
        accepted_form: Some(form),
    });

    // Act
    let r_unknown_src = unknown_source.decode_receipt(decode_params);
    let r_unknown_scheme = unknown_scheme.decode_receipt(decode_params);
    let r_header = mismatched_header.decode_receipt(decode_params);
    let r_zero_root = zero_root.decode_receipt(decode_params);
    let r_ov_port = non_zero_ov_port.decode_receipt(decode_params);
    let r_v4_len = bad_ipv4_len.decode_receipt(decode_params);
    let r_v6_len = bad_ipv6_len.decode_receipt(decode_params);
    let r_ov_len = bad_overlay_len.decode_receipt(decode_params);
    let r_ov_utf8 = bad_utf8_ov.decode_receipt(decode_params);
    let r_policy = private_ip_under_global.decode_receipt(decode_params);

    // Assert
    assert_eq!(
        r_unknown_src,
        Err(SwarmLocatorsError::UnknownWireCode {
            domain: SwarmLocatorDomain::DiscoverySource,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        r_unknown_scheme,
        Err(SwarmLocatorsError::MerkleCommitment(
            MerkleCommitmentError::UnknownCommitmentSchemeWireCode {
                unrecognized_wire_code: 99_u8,
            }
        ))
    );
    assert_eq!(r_header, Err(SwarmLocatorsError::EncodedHeaderTagMismatch));
    assert_eq!(
        r_zero_root,
        Err(SwarmLocatorsError::MerkleCommitment(
            MerkleCommitmentError::AllZeroMerkleRoot {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            }
        ))
    );
    assert_eq!(
        r_ov_port,
        Err(SwarmLocatorsError::NonZeroOverlayRelayPort { actual_port: 443 })
    );
    assert_eq!(
        r_v4_len,
        Err(SwarmLocatorsError::InvalidEndpointPayloadLength {
            endpoint_kind: CandidatePeerEndpointKind::Ipv4,
            actual_bytes: 5,
        })
    );
    assert_eq!(
        r_v6_len,
        Err(SwarmLocatorsError::InvalidEndpointPayloadLength {
            endpoint_kind: CandidatePeerEndpointKind::Ipv6,
            actual_bytes: 4,
        })
    );
    assert_eq!(
        r_ov_len,
        Err(SwarmLocatorsError::InvalidEndpointPayloadLength {
            endpoint_kind: CandidatePeerEndpointKind::OverlayRelay,
            actual_bytes: OVERLAY_ENDPOINT_ID_BYTES,
        })
    );
    assert_eq!(
        r_ov_utf8,
        Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: 10 })
    );
    assert_eq!(
        r_policy,
        Err(SwarmLocatorsError::DisallowedPeerIpReachability {
            policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            actual_reachability: PeerIpReachability::PrivateOrLan,
        })
    );
} // candidate_peer_product_decode_receipt_refuses_corrupt_headers_endpoint_widths_overlay_ports_and_policies
