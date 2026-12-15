//! Unit tests for `HandshakeKeyCommitment` form encoding, descriptor reading, and receipt decoding.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldKind, FieldValue};

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::mock_malformed::{encode_versioned_raw_evm_frame, prepend_v1_tag};
use super::{
    HANDSHAKE_KEY_COMMITMENT_ABI_BYTES, HANDSHAKE_KEY_COMMITMENT_ENCODED_BYTES,
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParamsOverrides,
    HandshakeKeyCommitmentViewOverrides, KeyCommitmentDomain, KeyCommitmentEncodingVersion,
    KeyCommitmentError, SignatureSchemeId, build_handshake_key_commitment_constructor_params,
    build_handshake_key_commitment_receipt_params, build_handshake_key_commitment_view,
};

/// Covers: S42@v2, XA-01@v2, BRANCH-HANDSHAKE-COMMITMENT-ENCODE-DISALLOWED-SCHEME, BRANCH-HANDSHAKE-COMMITMENT-ENCODE-ZERO-REFUSAL, BRANCH-HANDSHAKE-COMMITMENT-ENCODE-VALID@v2, BRANCH-HANDSHAKE-COMMITMENT-DECODE-FORM-MISMATCH, BRANCH-HANDSHAKE-COMMITMENT-DECODE-EMPTY-ENCODING, BRANCH-HANDSHAKE-COMMITMENT-DECODE-UNSUPPORTED-VERSION, BRANCH-HANDSHAKE-COMMITMENT-DECODE-CODEC-REFUSAL@v2, BRANCH-HANDSHAKE-COMMITMENT-DECODE-UNKNOWN-SCHEME-WIRE-CODE@v2, BRANCH-HANDSHAKE-COMMITMENT-DECODE-DISALLOWED-SCHEME@v2, BRANCH-HANDSHAKE-COMMITMENT-DECODE-ZERO-REFUSAL@v2, BRANCH-HANDSHAKE-COMMITMENT-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: HandshakeKeyCommitment enforces per-form signature-scheme admission and non-zero 64-byte commitments on encode and decode, refuses form mismatches, empty encodings, unsupported encoding-version tags, and non-canonical EVM ABI words, and round-trips V1-prefixed 97-byte frames across all three forms.
/// Arrange: disallowed-scheme and zero-commitment constructor params, valid PQ/LaunchStage/AnyScheme views, empty and unsupported-version wire encodings, V1-prefixed dirty Uint16 padding, and V1-prefixed raw ABI frames carrying unknown scheme code 0x0009, disallowed Ed25519 under PostQuantumOrHybridHandshake, and all-zero commitment.
/// Act: invoke HandshakeKeyCommitment::try_new, form_descriptor, and decode_receipt across all branches.
/// Assert: every refusal matches its exact KeyCommitmentError variant via assert_eq!, and valid frames encode to 97 bytes with V1 leading tag and round-trip cleanly.
#[test]
fn handshake_key_commitment_enforces_scheme_admission_nonzero_bytes_and_wire_conformance() {
    // Arrange
    let ed25519_disallowed_pq_params = build_handshake_key_commitment_constructor_params(
        HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    commitment: None,
                },
            )),
        },
    );
    let secp_disallowed_launch_params = build_handshake_key_commitment_constructor_params(
        HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Secp256k1),
                    commitment: None,
                },
            )),
        },
    );
    let zero_params = build_handshake_key_commitment_constructor_params(
        HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        },
    );
    let valid_pq_view = build_handshake_key_commitment_view(HandshakeKeyCommitmentViewOverrides {
        scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
        commitment: Some([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let valid_launch_view =
        build_handshake_key_commitment_view(HandshakeKeyCommitmentViewOverrides {
            scheme_id: Some(SignatureSchemeId::Ed25519),
            commitment: Some([0x7B_u8; BYTES64_IDENTIFIER_BYTES]),
        });
    let valid_any_view = build_handshake_key_commitment_view(HandshakeKeyCommitmentViewOverrides {
        scheme_id: Some(SignatureSchemeId::Secp256k1),
        commitment: Some([0x7C_u8; BYTES64_IDENTIFIER_BYTES]),
    });

    let schema = HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        .schema()
        .expect("handshake schema");
    let raw_empty = HandshakeKeyCommitment {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        encoding: Vec::new(),
    };
    let raw_bad_version_zero = HandshakeKeyCommitment {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        encoding: vec![0_u8; HANDSHAKE_KEY_COMMITMENT_ENCODED_BYTES],
    };
    let raw_bad_version_two = HandshakeKeyCommitment {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        encoding: vec![2_u8; HANDSHAKE_KEY_COMMITMENT_ENCODED_BYTES],
    };
    let mut dirty_uint16 = vec![0_u8; HANDSHAKE_KEY_COMMITMENT_ABI_BYTES];
    dirty_uint16[0] = 1_u8;
    dirty_uint16[31] = 1_u8;
    dirty_uint16[32..96].copy_from_slice(&[0x7A_u8; 64]);
    let raw_dirty_codec = HandshakeKeyCommitment {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        encoding: prepend_v1_tag(dirty_uint16),
    };
    let raw_unknown_scheme = HandshakeKeyCommitment {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint16(9),
                FieldValue::Bytes64([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
            ],
        ),
    };
    let raw_disallowed_scheme = HandshakeKeyCommitment {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint16(SignatureSchemeId::Ed25519.wire_code()),
                FieldValue::Bytes64([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
            ],
        ),
    };
    let raw_zero_commitment = HandshakeKeyCommitment {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ],
        ),
    };
    let pq_receipt = build_handshake_key_commitment_receipt_params(
        HandshakeKeyCommitmentReceiptParamsOverrides {
            accepted_form: Some(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        },
    );
    let launch_receipt = build_handshake_key_commitment_receipt_params(
        HandshakeKeyCommitmentReceiptParamsOverrides {
            accepted_form: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
        },
    );
    let any_receipt = build_handshake_key_commitment_receipt_params(
        HandshakeKeyCommitmentReceiptParamsOverrides {
            accepted_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
        },
    );

    // Act
    let disallowed_pq_err = HandshakeKeyCommitment::try_new(ed25519_disallowed_pq_params);
    let disallowed_launch_err = HandshakeKeyCommitment::try_new(secp_disallowed_launch_params);
    let zero_encode_err = HandshakeKeyCommitment::try_new(zero_params);
    let pq_product =
        HandshakeKeyCommitment::try_new(build_handshake_key_commitment_constructor_params(
            HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
                view: Some(valid_pq_view),
            },
        ))
        .expect("valid pq handshake commitment");
    let launch_product =
        HandshakeKeyCommitment::try_new(build_handshake_key_commitment_constructor_params(
            HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
                view: Some(valid_launch_view),
            },
        ))
        .expect("valid launch handshake commitment");
    let any_product =
        HandshakeKeyCommitment::try_new(build_handshake_key_commitment_constructor_params(
            HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
                view: Some(valid_any_view),
            },
        ))
        .expect("valid any-scheme commitment");

    // Assert
    assert_eq!(
        disallowed_pq_err,
        Err(
            KeyCommitmentError::SignatureSchemeDisallowedForHandshakeForm {
                form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                scheme_id: SignatureSchemeId::Ed25519,
            }
        )
    );
    assert_eq!(
        disallowed_launch_err,
        Err(
            KeyCommitmentError::SignatureSchemeDisallowedForHandshakeForm {
                form_descriptor: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                scheme_id: SignatureSchemeId::Secp256k1,
            }
        )
    );
    assert_eq!(
        zero_encode_err,
        Err(KeyCommitmentError::ZeroHandshakeKeyCommitment)
    );
    assert_eq!(
        pq_product.form_descriptor(),
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
    );
    assert_eq!(
        pq_product.encoding.len(),
        HANDSHAKE_KEY_COMMITMENT_ENCODED_BYTES
    );
    assert_eq!(
        pq_product.encoding[0],
        KeyCommitmentEncodingVersion::V1.wire_code()
    );
    assert_eq!(
        pq_product.decode_receipt(launch_receipt),
        Err(KeyCommitmentError::HandshakeKeyCommitmentFormMismatch {
            expected_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            actual_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        })
    );
    assert_eq!(
        raw_empty.decode_receipt(pq_receipt),
        Err(KeyCommitmentError::EmptyProductEncoding)
    );
    assert_eq!(
        raw_bad_version_zero.decode_receipt(pq_receipt),
        Err(KeyCommitmentError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        raw_bad_version_two.decode_receipt(pq_receipt),
        Err(KeyCommitmentError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        raw_dirty_codec.decode_receipt(pq_receipt),
        Err(KeyCommitmentError::CanonicalCodec(
            CanonicalCodecError::NonCanonicalEncoding {
                index: 0,
                kind: FieldKind::Uint16,
            }
        ))
    );
    assert_eq!(
        raw_unknown_scheme.decode_receipt(pq_receipt),
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::SignatureScheme,
            wire_code: 9,
        })
    );
    assert_eq!(
        raw_disallowed_scheme.decode_receipt(pq_receipt),
        Err(
            KeyCommitmentError::SignatureSchemeDisallowedForHandshakeForm {
                form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                scheme_id: SignatureSchemeId::Ed25519,
            }
        )
    );
    assert_eq!(
        raw_zero_commitment.decode_receipt(pq_receipt),
        Err(KeyCommitmentError::ZeroHandshakeKeyCommitment)
    );
    assert_eq!(pq_product.decode_receipt(pq_receipt), Ok(valid_pq_view));
    assert_eq!(
        launch_product.decode_receipt(launch_receipt),
        Ok(valid_launch_view)
    );
    assert_eq!(any_product.decode_receipt(any_receipt), Ok(valid_any_view));
} // handshake_key_commitment_enforces_scheme_admission_nonzero_bytes_and_wire_conformance
