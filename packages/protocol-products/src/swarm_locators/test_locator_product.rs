//! Unit tests for [`SwarmLocatorProduct::try_new`] form-encoder validation refusals.

#![allow(clippy::expect_used, clippy::panic)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParamsOverrides, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParamsOverrides, arb_malformed_deployment_id,
    arb_malformed_parameter_set_digest, build_deployment_id, build_deployment_id_receipt_params,
    build_parameter_set_digest_receipt_params,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::mock::format_canonical_magnet_for_btih;
use super::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorViewOverrides, MAX_MAGNET_URI_BYTES,
    MAX_RELAY_HINT_URI_BYTES, MerkleStreamLocatorViewOverrides, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorTargetView, SwarmLocatorViewOverrides, SwarmLocatorsError,
    build_bit_torrent_v1_locator_view, build_merkle_stream_locator_view,
    build_swarm_locator_product_constructor_params, build_swarm_locator_view,
};

/// Covers: SW-01@v2, XA-01@v2, BS20, BRANCH-LOCATOR-ENCODE-VIEW-MISMATCH, BRANCH-LOCATOR-ENCODE-IDENTITY-REFUSAL
/// Contract: SwarmLocatorProduct::try_new refuses mismatched (scope, locator_kind, scheme_id) pairs with LocatorViewDoesNotMatchForm and propagates DeploymentId/ParameterSetDigest receipt-decode refusals unchanged.
/// Arrange: scope-mismatched, kind-mismatched, and scheme-mismatched views plus malformed DeploymentId and ParameterSetDigest wrappers from deployment_identity.
/// Act: invoke SwarmLocatorProduct::try_new on all five constructor parameter fixtures.
/// Assert: metadata mismatches return LocatorViewDoesNotMatchForm and malformed DeploymentId/ParameterSetDigest return SwarmLocatorsError::DeploymentIdentity.
#[test]
fn swarm_locator_product_try_new_refuses_form_view_mismatches_and_corrupt_identities() {
    // Arrange
    let root_ct512 = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: None,
    });
    let root_bao = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let form_bt_root = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let scope_mismatch = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(form_bt_root),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: build_deployment_id(
                        DeploymentIdConstructorParamsOverrides::default(),
                    ),
                    object_root: root_ct512,
                }),
                ..Default::default()
            })),
        },
    );
    let kind_mismatch = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(form_bt_root),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides::default()),
                )),
                ..Default::default()
            })),
        },
    );
    let scheme_mismatch = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(form_bt_root),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: root_bao,
                }),
                ..Default::default()
            })),
        },
    );

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x91_u8; 32]),
    );
    let bad_dep = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .new_tree(&mut runner)
        .expect("malformed DeploymentId tree")
        .current();
    let expected_dep_err = bad_dep
        .decode_receipt(build_deployment_id_receipt_params(
            DeploymentIdReceiptParamsOverrides {
                accepted_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            },
        ))
        .expect_err("malformed DeploymentId fails decode_receipt");
    let bad_digest =
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .expect("malformed ParameterSetDigest tree")
            .current();
    let expected_digest_err = bad_digest
        .decode_receipt(build_parameter_set_digest_receipt_params(
            ParameterSetDigestReceiptParamsOverrides {
                accepted_form: Some(ParameterSetDigestFormDescriptor::CanonicalBytes64),
            },
        ))
        .expect_err("malformed ParameterSetDigest fails decode_receipt");

    let bad_dep_params = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id: bad_dep,
                    object_root: root_ct512,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides::default()),
                )),
            })),
        },
    );
    let bad_digest_params = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id: build_deployment_id(
                        DeploymentIdConstructorParamsOverrides::default(),
                    ),
                    parameter_set_digest: bad_digest,
                    object_root: root_ct512,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides::default()),
                )),
            })),
        },
    );

    // Act
    let r_scope = SwarmLocatorProduct::try_new(scope_mismatch);
    let r_kind = SwarmLocatorProduct::try_new(kind_mismatch);
    let r_scheme = SwarmLocatorProduct::try_new(scheme_mismatch);
    let r_dep = SwarmLocatorProduct::try_new(bad_dep_params);
    let r_digest = SwarmLocatorProduct::try_new(bad_digest_params);

    // Assert
    assert_eq!(
        r_scope,
        Err(SwarmLocatorsError::LocatorViewDoesNotMatchForm)
    );
    assert_eq!(r_kind, Err(SwarmLocatorsError::LocatorViewDoesNotMatchForm));
    assert_eq!(
        r_scheme,
        Err(SwarmLocatorsError::LocatorViewDoesNotMatchForm)
    );
    assert_eq!(
        r_dep,
        Err(SwarmLocatorsError::DeploymentIdentity(expected_dep_err))
    );
    assert_eq!(
        r_digest,
        Err(SwarmLocatorsError::DeploymentIdentity(expected_digest_err))
    );
} // swarm_locator_product_try_new_refuses_form_view_mismatches_and_corrupt_identities

/// Covers: SW-01@v2, SW-02@v2, BS20, BRANCH-LOCATOR-ENCODE-ALL-ZERO-BTIH-REFUSED, BRANCH-LOCATOR-ENCODE-INVALID-MAGNET-OR-BTIH-MISMATCH, BRANCH-LOCATOR-ENCODE-FORBIDDEN-PEER-ENDPOINT, BRANCH-LOCATOR-ENCODE-INVALID-RELAY-HINT
/// Contract: SwarmLocatorProduct::try_new refuses all-zero BTIH, malformed/uppercase/mismatched magnet URIs, embedded x.pe= or raw IPv4/IPv6 peer endpoints, and malformed relay hints.
/// Arrange: direct builder fixtures targeting AllZeroBtih, short/overlong/uppercase/fragment/bad-query InvalidMagnetUri, MagnetBtihMismatch, x.pe=/IPv4/IPv6 ForbiddenPeerEndpointInLocator, and short/overlong/bad-scheme/bad-port InvalidRelayHintUri.
/// Act: invoke SwarmLocatorProduct::try_new on each addressing fixture.
/// Assert: every call returns the exact corresponding SwarmLocatorsError variant.
#[test]
fn swarm_locator_product_try_new_enforces_btih_magnet_peerless_and_relay_hint_rules() {
    // Arrange
    let bt_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let ms_form = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let btih_a = [0x1a_u8; BTIH_V1_BYTE_LENGTH];
    let btih_b = [0x2b_u8; BTIH_V1_BYTE_LENGTH];

    let zero_btih = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some([0_u8; BTIH_V1_BYTE_LENGTH]),
                        magnet_uri: Some(format_canonical_magnet_for_btih(btih_a, "")),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let short_magnet = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some(btih_a),
                        magnet_uri: Some(String::from("magnet:?xt=urn:btih:1a")),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let overlong_magnet_str = format_canonical_magnet_for_btih(
        btih_a,
        &format!("&dn={}", "a".repeat(MAX_MAGNET_URI_BYTES)),
    );
    let overlong_magnet_len = overlong_magnet_str.len();
    let overlong_magnet = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some(btih_a),
                        magnet_uri: Some(overlong_magnet_str),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let uppercase_magnet_str = format!("magnet:?xt=urn:btih:{}", "1A".repeat(BTIH_V1_BYTE_LENGTH));
    let uppercase_magnet = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some(btih_a),
                        magnet_uri: Some(uppercase_magnet_str),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let fragment_magnet_str = format_canonical_magnet_for_btih(btih_a, "#frag");
    let fragment_magnet_len = fragment_magnet_str.len();
    let fragment_magnet = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some(btih_a),
                        magnet_uri: Some(fragment_magnet_str),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let bad_query_str = format_canonical_magnet_for_btih(btih_a, "&dn=");
    let bad_query_len = bad_query_str.len();
    let bad_query_magnet = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some(btih_a),
                        magnet_uri: Some(bad_query_str),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let mismatch_magnet = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some(btih_a),
                        magnet_uri: Some(format_canonical_magnet_for_btih(btih_b, "")),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let xpe_magnet = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some(btih_a),
                        magnet_uri: Some(format_canonical_magnet_for_btih(
                            btih_a,
                            "&X.PE=peer.example.com:6881",
                        )),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let raw_ip_tracker_magnet = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(bt_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                    build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                        btih: Some(btih_a),
                        magnet_uri: Some(format_canonical_magnet_for_btih(
                            btih_a,
                            "&tr=udp://192.0.2.10:6969/announce",
                        )),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let raw_ip_hint = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(ms_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(Some(String::from("quic://[2001:db8::1]:4433"))),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let short_hint = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(ms_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(Some(String::from("iroh://ab"))),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let bad_scheme_hint = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(ms_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(Some(String::from("http://relay.example.com:80"))),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let bad_port_hint = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(ms_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(Some(String::from("https://relay.example.com:0"))),
                    }),
                )),
                ..Default::default()
            })),
        },
    );
    let overlong_hint_str = format!("https://a.b/{}", "r".repeat(MAX_RELAY_HINT_URI_BYTES));
    let overlong_hint_len = overlong_hint_str.len();
    let overlong_hint = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(ms_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(Some(overlong_hint_str)),
                    }),
                )),
                ..Default::default()
            })),
        },
    );

    // Act
    let r_zero_btih = SwarmLocatorProduct::try_new(zero_btih);
    let r_short_magnet = SwarmLocatorProduct::try_new(short_magnet);
    let r_overlong_magnet = SwarmLocatorProduct::try_new(overlong_magnet);
    let r_uppercase = SwarmLocatorProduct::try_new(uppercase_magnet);
    let r_fragment = SwarmLocatorProduct::try_new(fragment_magnet);
    let r_bad_query = SwarmLocatorProduct::try_new(bad_query_magnet);
    let r_mismatch = SwarmLocatorProduct::try_new(mismatch_magnet);
    let r_xpe = SwarmLocatorProduct::try_new(xpe_magnet);
    let r_ip_tracker = SwarmLocatorProduct::try_new(raw_ip_tracker_magnet);
    let r_ip_hint = SwarmLocatorProduct::try_new(raw_ip_hint);
    let r_short_hint = SwarmLocatorProduct::try_new(short_hint);
    let r_bad_scheme_hint = SwarmLocatorProduct::try_new(bad_scheme_hint);
    let r_bad_port_hint = SwarmLocatorProduct::try_new(bad_port_hint);
    let r_overlong_hint = SwarmLocatorProduct::try_new(overlong_hint);

    // Assert
    assert_eq!(r_zero_btih, Err(SwarmLocatorsError::AllZeroBtih));
    assert_eq!(
        r_short_magnet,
        Err(SwarmLocatorsError::InvalidMagnetUri { byte_length: 22 })
    );
    assert_eq!(
        r_overlong_magnet,
        Err(SwarmLocatorsError::InvalidMagnetUri {
            byte_length: overlong_magnet_len,
        })
    );
    assert_eq!(
        r_uppercase,
        Err(SwarmLocatorsError::InvalidMagnetUri { byte_length: 60 })
    );
    assert_eq!(
        r_fragment,
        Err(SwarmLocatorsError::InvalidMagnetUri {
            byte_length: fragment_magnet_len,
        })
    );
    assert_eq!(
        r_bad_query,
        Err(SwarmLocatorsError::InvalidMagnetUri {
            byte_length: bad_query_len,
        })
    );
    assert_eq!(r_mismatch, Err(SwarmLocatorsError::MagnetBtihMismatch));
    assert_eq!(
        r_xpe,
        Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator)
    );
    assert_eq!(
        r_ip_tracker,
        Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator)
    );
    assert_eq!(
        r_ip_hint,
        Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator)
    );
    assert_eq!(
        r_short_hint,
        Err(SwarmLocatorsError::InvalidRelayHintUri { byte_length: 9 })
    );
    assert_eq!(
        r_bad_scheme_hint,
        Err(SwarmLocatorsError::InvalidRelayHintUri { byte_length: 27 })
    );
    assert_eq!(
        r_bad_port_hint,
        Err(SwarmLocatorsError::InvalidRelayHintUri { byte_length: 27 })
    );
    assert_eq!(
        r_overlong_hint,
        Err(SwarmLocatorsError::InvalidRelayHintUri {
            byte_length: overlong_hint_len,
        })
    );
} // swarm_locator_product_try_new_enforces_btih_magnet_peerless_and_relay_hint_rules
