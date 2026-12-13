//! Unit tests for [`SwarmLocatorProduct`] round-trip encoding/decoding across all `24` forms and
//! [`SwarmLocatorProduct::decode_receipt`] conformance refusals.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::DeploymentIdentityError;
use crate::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::mock::format_canonical_magnet_for_btih;
use super::mock_malformed::encode_raw_frame_for_codec;
use super::{
    BTIH_V1_BYTE_LENGTH, DecodeSwarmLocatorParamsOverrides, MerkleStreamLocatorViewOverrides,
    SwarmCodecKind, SwarmLocatorDomain, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorScope, SwarmLocatorTargetView, SwarmLocatorViewOverrides, SwarmLocatorsError,
    build_decode_swarm_locator_params, build_merkle_stream_locator_view,
    build_swarm_locator_product, build_swarm_locator_product_constructor_params,
    build_swarm_locator_view,
};

/// Covers: SW-01, XA-01, BRANCH-LOCATOR-ENCODE-SUCCESS, BRANCH-LOCATOR-DECODE-SUCCESS, BRANCH-LOCATOR-DECODE-FORM-MISMATCH, BRANCH-LOCATOR-DECODE-CODEC-REFUSAL
/// Contract: SwarmLocatorProduct encodes and decodes all 24 closed forms across FieldFrame and EvmAbi (including None and Some relay hints) and refuses mismatched accepted_form and truncated wire payloads.
/// Arrange: valid constructor params across all 24 SwarmLocatorForm::ALL variants, a MerkleStreamNative None-hint view, a mismatched accepted_form pair, and truncated FieldFrame/EvmAbi wrappers.
/// Act: encode and decode every form variant, decode against a distinct accepted_form, and decode both truncated wrappers.
/// Assert: every valid wrapper preserves form() and round-trips its exact SwarmLocatorView, form mismatch returns LocatorFormMismatch, and truncated wire bytes return CanonicalCodec.
#[test]
fn swarm_locator_product_round_trips_all_24_forms_and_refuses_form_and_codec_mismatches() {
    // Arrange
    let forms = SwarmLocatorForm::ALL;
    let first_form = forms[0];
    let second_form = forms[1];
    let ms_none_form = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let ms_none_params = build_swarm_locator_product_constructor_params(
        SwarmLocatorProductConstructorParamsOverrides {
            form: Some(ms_none_form),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                        bytes: None,
                    }),
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(None),
                    }),
                )),
            })),
        },
    );
    let truncated_ff = SwarmLocatorProduct {
        form: first_form,
        canonical_bytes: vec![0x00_u8],
    };
    let truncated_evm = SwarmLocatorProduct {
        form: second_form,
        canonical_bytes: vec![0x00_u8; 16],
    };

    // Act & Assert
    for form in forms {
        // Arrange
        let params = build_swarm_locator_product_constructor_params(
            SwarmLocatorProductConstructorParamsOverrides {
                form: Some(form),
                view: None,
            },
        );

        // Act
        let product = SwarmLocatorProduct::try_new(params.clone()).expect("valid locator encodes");
        let decoded = product
            .decode_receipt(build_decode_swarm_locator_params(
                DecodeSwarmLocatorParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid locator decodes");

        // Assert
        assert_eq!(product.form(), form);
        assert_eq!(decoded.view, params.view);
    }

    // Act
    let ms_none_product =
        SwarmLocatorProduct::try_new(ms_none_params.clone()).expect("None relay hint encodes");
    let ms_none_decoded = ms_none_product
        .decode_receipt(build_decode_swarm_locator_params(
            DecodeSwarmLocatorParamsOverrides {
                accepted_form: Some(ms_none_form),
            },
        ))
        .expect("None relay hint decodes");
    let mismatch_res = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(first_form),
        view: None,
    })
    .decode_receipt(build_decode_swarm_locator_params(
        DecodeSwarmLocatorParamsOverrides {
            accepted_form: Some(second_form),
        },
    ));
    let ff_codec_res = truncated_ff.decode_receipt(build_decode_swarm_locator_params(
        DecodeSwarmLocatorParamsOverrides {
            accepted_form: Some(first_form),
        },
    ));
    let evm_codec_res = truncated_evm.decode_receipt(build_decode_swarm_locator_params(
        DecodeSwarmLocatorParamsOverrides {
            accepted_form: Some(second_form),
        },
    ));

    // Assert
    assert_eq!(ms_none_decoded.view, ms_none_params.view);
    assert_eq!(
        mismatch_res,
        Err(SwarmLocatorsError::LocatorFormMismatch {
            expected_form: second_form,
            actual_form: first_form,
        })
    );
    assert_eq!(
        ff_codec_res,
        Err(SwarmLocatorsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 2,
                actual_bytes: 1,
            }
        ))
    );
    assert_eq!(
        evm_codec_res,
        Err(SwarmLocatorsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 16,
            }
        ))
    );
} // swarm_locator_product_round_trips_all_24_forms_and_refuses_form_and_codec_mismatches

/// Covers: SW-01, SW-02, XA-01, BRANCH-LOCATOR-DECODE-HEADER-IDENTITY-OR-DOMAIN-REFUSAL
/// Contract: SwarmLocatorProduct::decode_receipt refuses unknown/mismatched header tags, all-zero target identities/roots, non-canonical Blake3Bao1k padding, non-empty false relay hints, and invalid UTF-8 or peer-bearing addressing bytes.
/// Arrange: schema-conforming corrupted FieldFrame/EvmAbi wrappers covering unknown locator_kind wire code 0, unknown scheme_id wire code 99, scope header mismatch, all-zero DeploymentId, dirty Blake3Bao1k root padding, invalid UTF-8 magnet bytes, embedded x.pe= magnet URI, and Bool(false) with non-empty relay-hint bytes.
/// Act: invoke decode_receipt against each wrapper's declared accepted_form.
/// Assert: returns exact UnknownWireCode, MerkleCommitment(UnknownCommitmentSchemeWireCode), EncodedHeaderTagMismatch, DeploymentIdentity(ZeroDeploymentId), MerkleCommitment(NonCanonicalBlake3RootPadding), InvalidMagnetUri, ForbiddenPeerEndpointInLocator, and NonCanonicalEmptyRelayHint errors.
#[test]
fn swarm_locator_product_decode_receipt_refuses_corrupt_headers_identities_and_domain_invariants() {
    // Arrange
    let bt_sidecar_form = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let bt_schema = bt_sidecar_form.schema().expect("sidecar schema");
    let btih = [0x44_u8; BTIH_V1_BYTE_LENGTH];
    let valid_magnet = format_canonical_magnet_for_btih(btih, "").into_bytes();
    let mut valid_bao_root = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    valid_bao_root[0] = 0x55_u8;
    let mut dirty_bao_root = valid_bao_root;
    dirty_bao_root[32] = 0x01_u8;

    let unknown_kind_wrapper = SwarmLocatorProduct {
        form: bt_sidecar_form,
        canonical_bytes: encode_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &bt_schema,
            vec![
                FieldValue::Uint8(0_u8),
                FieldValue::Uint8(SwarmLocatorScope::DeploymentSidecar.wire_code()),
                FieldValue::Uint8(CommitmentSchemeId::Blake3Bao1k.wire_code()),
                FieldValue::Bytes64([0x11_u8; 64]),
                FieldValue::Bytes64([0x22_u8; 64]),
                FieldValue::Bytes64(valid_bao_root),
                FieldValue::Bytes20(btih),
                FieldValue::Bytes(valid_magnet.clone()),
            ],
        ),
    };
    let unknown_scheme_wrapper = SwarmLocatorProduct {
        form: bt_sidecar_form,
        canonical_bytes: encode_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &bt_schema,
            vec![
                FieldValue::Uint8(SwarmLocatorKind::BitTorrentV1.wire_code()),
                FieldValue::Uint8(SwarmLocatorScope::DeploymentSidecar.wire_code()),
                FieldValue::Uint8(99_u8),
                FieldValue::Bytes64([0x11_u8; 64]),
                FieldValue::Bytes64([0x22_u8; 64]),
                FieldValue::Bytes64(valid_bao_root),
                FieldValue::Bytes20(btih),
                FieldValue::Bytes(valid_magnet.clone()),
            ],
        ),
    };
    let header_mismatch_wrapper = SwarmLocatorProduct {
        form: bt_sidecar_form,
        canonical_bytes: encode_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &bt_schema,
            vec![
                FieldValue::Uint8(SwarmLocatorKind::BitTorrentV1.wire_code()),
                FieldValue::Uint8(SwarmLocatorScope::RootOnly.wire_code()),
                FieldValue::Uint8(CommitmentSchemeId::Blake3Bao1k.wire_code()),
                FieldValue::Bytes64([0x11_u8; 64]),
                FieldValue::Bytes64([0x22_u8; 64]),
                FieldValue::Bytes64(valid_bao_root),
                FieldValue::Bytes20(btih),
                FieldValue::Bytes(valid_magnet.clone()),
            ],
        ),
    };
    let zero_dep_wrapper = SwarmLocatorProduct {
        form: bt_sidecar_form,
        canonical_bytes: encode_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &bt_schema,
            vec![
                FieldValue::Uint8(SwarmLocatorKind::BitTorrentV1.wire_code()),
                FieldValue::Uint8(SwarmLocatorScope::DeploymentSidecar.wire_code()),
                FieldValue::Uint8(CommitmentSchemeId::Blake3Bao1k.wire_code()),
                FieldValue::Bytes64([0_u8; 64]),
                FieldValue::Bytes64([0x22_u8; 64]),
                FieldValue::Bytes64(valid_bao_root),
                FieldValue::Bytes20(btih),
                FieldValue::Bytes(valid_magnet.clone()),
            ],
        ),
    };
    let dirty_root_wrapper = SwarmLocatorProduct {
        form: bt_sidecar_form,
        canonical_bytes: encode_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &bt_schema,
            vec![
                FieldValue::Uint8(SwarmLocatorKind::BitTorrentV1.wire_code()),
                FieldValue::Uint8(SwarmLocatorScope::DeploymentSidecar.wire_code()),
                FieldValue::Uint8(CommitmentSchemeId::Blake3Bao1k.wire_code()),
                FieldValue::Bytes64([0x11_u8; 64]),
                FieldValue::Bytes64([0x22_u8; 64]),
                FieldValue::Bytes64(dirty_bao_root),
                FieldValue::Bytes20(btih),
                FieldValue::Bytes(valid_magnet),
            ],
        ),
    };
    let invalid_utf8_magnet_wrapper = SwarmLocatorProduct {
        form: bt_sidecar_form,
        canonical_bytes: encode_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &bt_schema,
            vec![
                FieldValue::Uint8(SwarmLocatorKind::BitTorrentV1.wire_code()),
                FieldValue::Uint8(SwarmLocatorScope::DeploymentSidecar.wire_code()),
                FieldValue::Uint8(CommitmentSchemeId::Blake3Bao1k.wire_code()),
                FieldValue::Bytes64([0x11_u8; 64]),
                FieldValue::Bytes64([0x22_u8; 64]),
                FieldValue::Bytes64(valid_bao_root),
                FieldValue::Bytes20(btih),
                FieldValue::Bytes(vec![0xFF_u8; 60]),
            ],
        ),
    };
    let xpe_magnet_wrapper = SwarmLocatorProduct {
        form: bt_sidecar_form,
        canonical_bytes: encode_raw_frame_for_codec(
            SwarmCodecKind::FieldFrame,
            &bt_schema,
            vec![
                FieldValue::Uint8(SwarmLocatorKind::BitTorrentV1.wire_code()),
                FieldValue::Uint8(SwarmLocatorScope::DeploymentSidecar.wire_code()),
                FieldValue::Uint8(CommitmentSchemeId::Blake3Bao1k.wire_code()),
                FieldValue::Bytes64([0x11_u8; 64]),
                FieldValue::Bytes64([0x22_u8; 64]),
                FieldValue::Bytes64(valid_bao_root),
                FieldValue::Bytes20(btih),
                FieldValue::Bytes(
                    format_canonical_magnet_for_btih(btih, "&x.pe=192.0.2.1:6881").into_bytes(),
                ),
            ],
        ),
    };

    let ms_form = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let ms_schema = ms_form.schema().expect("merkle stream schema");
    let non_empty_false_hint_wrapper = SwarmLocatorProduct {
        form: ms_form,
        canonical_bytes: encode_raw_frame_for_codec(
            SwarmCodecKind::EvmAbi,
            &ms_schema,
            vec![
                FieldValue::Uint8(SwarmLocatorKind::MerkleStreamNative.wire_code()),
                FieldValue::Uint8(SwarmLocatorScope::RootOnly.wire_code()),
                FieldValue::Uint8(CommitmentSchemeId::CtMerkle512_4kV1.wire_code()),
                FieldValue::Bytes64([0x55_u8; 64]),
                FieldValue::Bool(false),
                FieldValue::Bytes(b"iroh://a.b".to_vec()),
            ],
        ),
    };

    let decode_bt = build_decode_swarm_locator_params(DecodeSwarmLocatorParamsOverrides {
        accepted_form: Some(bt_sidecar_form),
    });
    let decode_ms = build_decode_swarm_locator_params(DecodeSwarmLocatorParamsOverrides {
        accepted_form: Some(ms_form),
    });

    // Act
    let r_unknown_kind = unknown_kind_wrapper.decode_receipt(decode_bt);
    let r_unknown_scheme = unknown_scheme_wrapper.decode_receipt(decode_bt);
    let r_header_mismatch = header_mismatch_wrapper.decode_receipt(decode_bt);
    let r_zero_dep = zero_dep_wrapper.decode_receipt(decode_bt);
    let r_dirty_root = dirty_root_wrapper.decode_receipt(decode_bt);
    let r_utf8_magnet = invalid_utf8_magnet_wrapper.decode_receipt(decode_bt);
    let r_xpe_magnet = xpe_magnet_wrapper.decode_receipt(decode_bt);
    let r_false_hint = non_empty_false_hint_wrapper.decode_receipt(decode_ms);

    // Assert
    assert_eq!(
        r_unknown_kind,
        Err(SwarmLocatorsError::UnknownWireCode {
            domain: SwarmLocatorDomain::LocatorKind,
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
    assert_eq!(
        r_header_mismatch,
        Err(SwarmLocatorsError::EncodedHeaderTagMismatch)
    );
    assert_eq!(
        r_zero_dep,
        Err(SwarmLocatorsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroDeploymentId
        ))
    );
    assert_eq!(
        r_dirty_root,
        Err(SwarmLocatorsError::MerkleCommitment(
            MerkleCommitmentError::NonCanonicalBlake3RootPadding
        ))
    );
    assert_eq!(
        r_utf8_magnet,
        Err(SwarmLocatorsError::InvalidMagnetUri { byte_length: 60 })
    );
    assert_eq!(
        r_xpe_magnet,
        Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator)
    );
    assert_eq!(
        r_false_hint,
        Err(SwarmLocatorsError::NonCanonicalEmptyRelayHint { actual_bytes: 10 })
    );
} // swarm_locator_product_decode_receipt_refuses_corrupt_headers_identities_and_domain_invariants
