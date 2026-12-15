//! Unit tests for `PqKeyCommitment` (`InitialMlDsa87Anchor` and `RotationGuardedMlDsa87`) form encoders, descriptor readers, and receipt decoders.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::mock_malformed::{encode_versioned_raw_evm_frame, prepend_v1_tag};
use super::{
    InitialPqKeyCommitmentViewOverrides, KeyCommitmentDomain, KeyCommitmentEncodingVersion,
    KeyCommitmentError, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    PQ_KEY_COMMITMENT_INITIAL_ENCODED_BYTES, PQ_KEY_COMMITMENT_ROTATED_ENCODED_BYTES,
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParamsOverrides, PqKeyCommitmentView,
    RotationGuardedPqKeyCommitmentViewOverrides, SignatureSchemeId,
    build_initial_pq_key_commitment_view, build_pq_key_commitment_constructor_params,
    build_pq_key_commitment_receipt_params, build_rotation_guarded_pq_key_commitment_view,
};

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, BRANCH-PQ-COMMITMENT-ENCODE-FORM-MISMATCH, BRANCH-PQ-COMMITMENT-ENCODE-NON-MLDSA87-REFUSAL, BRANCH-PQ-COMMITMENT-ENCODE-ZERO-ANCHOR-REFUSAL, BRANCH-PQ-COMMITMENT-ENCODE-ROTATION-LINEAGE-OR-NONCE-REFUSAL, BRANCH-PQ-COMMITMENT-ENCODE-ROTATION-CALLDATA-REFUSAL, BRANCH-PQ-COMMITMENT-ENCODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: PqKeyCommitment::try_new enforces descriptor-view agreement, exclusive ML-DSA-87 anchor authority, non-zero commitments, distinct non-zero previous_commitment, explicit_rotation_nonce >= 1, and non-zero exact-width 2592B public-key and 4627B self-signature calldata payloads before emitting V1-prefixed 97B and 7553B frames.
/// Arrange: form-mismatched params, non-ML-DSA-87 initial/rotated views, zero commitment/previous_commitment, unchanged self-rotation, zero nonce, wrong-length and zeroed ML-DSA-87 public-key and signature slices, and valid initial and rotation-guarded views.
/// Act: invoke PqKeyCommitment::try_new and form_descriptor across all cases.
/// Assert: each invalid input returns exact Err(KeyCommitmentError::*) via assert_eq!, and valid initial and rotated anchors encode to 97 bytes and 7,553 bytes with V1 leading tag and matching form_descriptor.
#[test]
fn pq_key_commitment_try_new_enforces_mldsa87_authority_rotation_lineage_and_calldata_widths() {
    // Arrange
    let valid_initial_view = PqKeyCommitmentView::InitialAnchor(
        build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides::default()),
    );
    let valid_rotated_view =
        PqKeyCommitmentView::RotationGuarded(build_rotation_guarded_pq_key_commitment_view(
            RotationGuardedPqKeyCommitmentViewOverrides::default(),
        ));
    let mismatch_params =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(valid_initial_view.clone()),
        });
    let non_mldsa87_initial =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: Some(PqKeyCommitmentView::InitialAnchor(
                build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Secp256k1),
                    commitment: None,
                }),
            )),
        });
    let non_mldsa87_rotated =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_initial =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: Some(PqKeyCommitmentView::InitialAnchor(
                build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                    scheme_id: None,
                    commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        });
    let zero_rotated_new =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        new_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_prev =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        previous_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });
    let unchanged_rot =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        previous_commitment: Some([0x91_u8; BYTES64_IDENTIFIER_BYTES]),
                        new_commitment: Some([0x91_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_nonce =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        explicit_rotation_nonce: Some(0),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });
    let short_pk =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        authorizing_mldsa87_public_key: Some(vec![0x11_u8; 100]),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_pk =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        authorizing_mldsa87_public_key: Some(vec![
                            0_u8;
                            ML_DSA_87_PUBLIC_KEY_BYTES
                        ]),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });
    let short_sig =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        mldsa87_self_signature: Some(vec![0x22_u8; 200]),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });
    let zero_sig =
        build_pq_key_commitment_constructor_params(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(PqKeyCommitmentView::RotationGuarded(
                build_rotation_guarded_pq_key_commitment_view(
                    RotationGuardedPqKeyCommitmentViewOverrides {
                        mldsa87_self_signature: Some(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                        ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                    },
                ),
            )),
        });

    // Act
    let initial_product = PqKeyCommitment::try_new(build_pq_key_commitment_constructor_params(
        PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: Some(valid_initial_view),
        },
    ))
    .expect("valid initial pq anchor");
    let rotated_product = PqKeyCommitment::try_new(build_pq_key_commitment_constructor_params(
        PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(valid_rotated_view),
        },
    ))
    .expect("valid rotated pq anchor");

    // Assert
    assert_eq!(
        PqKeyCommitment::try_new(mismatch_params),
        Err(KeyCommitmentError::PqKeyCommitmentFormMismatch {
            expected_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
    );
    assert_eq!(
        PqKeyCommitment::try_new(non_mldsa87_initial),
        Err(KeyCommitmentError::NonMlDsa87PqAnchorScheme {
            actual_scheme: SignatureSchemeId::Secp256k1,
        })
    );
    assert_eq!(
        PqKeyCommitment::try_new(non_mldsa87_rotated),
        Err(KeyCommitmentError::NonMlDsa87PqAnchorScheme {
            actual_scheme: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        })
    );
    assert_eq!(
        PqKeyCommitment::try_new(zero_initial),
        Err(KeyCommitmentError::ZeroPqKeyCommitment)
    );
    assert_eq!(
        PqKeyCommitment::try_new(zero_rotated_new),
        Err(KeyCommitmentError::ZeroPqKeyCommitment)
    );
    assert_eq!(
        PqKeyCommitment::try_new(zero_prev),
        Err(KeyCommitmentError::ZeroPreviousPqKeyCommitment)
    );
    assert_eq!(
        PqKeyCommitment::try_new(unchanged_rot),
        Err(KeyCommitmentError::UnchangedRotatedPqKeyCommitment)
    );
    assert_eq!(
        PqKeyCommitment::try_new(zero_nonce),
        Err(KeyCommitmentError::ZeroExplicitRotationNonce)
    );
    assert_eq!(
        PqKeyCommitment::try_new(short_pk),
        Err(KeyCommitmentError::InvalidRotationMlDsa87PublicKeyLength {
            expected_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            actual_bytes: 100,
        })
    );
    assert_eq!(
        PqKeyCommitment::try_new(zero_pk),
        Err(KeyCommitmentError::ZeroRotationMlDsa87PublicKey)
    );
    assert_eq!(
        PqKeyCommitment::try_new(short_sig),
        Err(KeyCommitmentError::InvalidRotationMlDsa87SignatureLength {
            expected_bytes: ML_DSA_87_SIGNATURE_BYTES,
            actual_bytes: 200,
        })
    );
    assert_eq!(
        PqKeyCommitment::try_new(zero_sig),
        Err(KeyCommitmentError::ZeroRotationMlDsa87Signature)
    );
    assert_eq!(
        initial_product.form_descriptor(),
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    );
    assert_eq!(
        initial_product.encoding.len(),
        PQ_KEY_COMMITMENT_INITIAL_ENCODED_BYTES
    );
    assert_eq!(
        initial_product.encoding[0],
        KeyCommitmentEncodingVersion::V1.wire_code()
    );
    assert_eq!(
        rotated_product.form_descriptor(),
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
    );
    assert_eq!(
        rotated_product.encoding.len(),
        PQ_KEY_COMMITMENT_ROTATED_ENCODED_BYTES
    );
    assert_eq!(
        rotated_product.encoding[0],
        KeyCommitmentEncodingVersion::V1.wire_code()
    );
} // pq_key_commitment_try_new_enforces_mldsa87_authority_rotation_lineage_and_calldata_widths

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, BRANCH-PQ-COMMITMENT-DECODE-FORM-MISMATCH, BRANCH-PQ-COMMITMENT-DECODE-EMPTY-ENCODING, BRANCH-PQ-COMMITMENT-DECODE-UNSUPPORTED-VERSION, BRANCH-PQ-COMMITMENT-DECODE-CODEC-REFUSAL@v2, BRANCH-PQ-COMMITMENT-DECODE-UNKNOWN-OR-NON-MLDSA87-SCHEME@v2, BRANCH-PQ-COMMITMENT-DECODE-INVARIANT-REFUSAL@v2, BRANCH-PQ-COMMITMENT-DECODE-VALID@v2
/// Contract: PqKeyCommitment::decode_receipt refuses form mismatches, empty encodings, unsupported encoding-version tags, EVM ABI framing violations, unknown or non-ML-DSA-87 scheme wire codes, and zeroed/unchanged/zero-nonce rotation fields, and round-trips both InitialMlDsa87Anchor and RotationGuardedMlDsa87 views.
/// Arrange: valid initial and rotated PqKeyCommitment instances, empty and unsupported-version wire payloads, V1-prefixed truncated wire payload, and V1-prefixed raw ABI frames carrying unknown scheme 0x00FF, MlDsa65 scheme, zero anchor, zero previous anchor, unchanged anchor, zero nonce, zero ML-DSA-87 public key, and zero ML-DSA-87 signature.
/// Act: invoke PqKeyCommitment::decode_receipt across all branches.
/// Assert: every refusal matches its exact KeyCommitmentError variant via assert_eq! and both valid forms decode to their exact views.
#[test]
fn pq_key_commitment_decode_receipt_enforces_wire_and_x33_rotation_invariants() {
    // Arrange
    let initial_view = PqKeyCommitmentView::InitialAnchor(build_initial_pq_key_commitment_view(
        InitialPqKeyCommitmentViewOverrides::default(),
    ));
    let rotated_view =
        PqKeyCommitmentView::RotationGuarded(build_rotation_guarded_pq_key_commitment_view(
            RotationGuardedPqKeyCommitmentViewOverrides::default(),
        ));
    let initial_product = PqKeyCommitment::try_new(build_pq_key_commitment_constructor_params(
        PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: Some(initial_view.clone()),
        },
    ))
    .expect("valid initial pq anchor");
    let rotated_product = PqKeyCommitment::try_new(build_pq_key_commitment_constructor_params(
        PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            view: Some(rotated_view.clone()),
        },
    ))
    .expect("valid rotated pq anchor");

    let init_schema = PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
        .schema()
        .expect("init schema");
    let rot_schema = PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
        .schema()
        .expect("rot schema");
    let prev = [0x43_u8; BYTES64_IDENTIFIER_BYTES];
    let next = [0x54_u8; BYTES64_IDENTIFIER_BYTES];
    let zero64 = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let pk = vec![0x65_u8; ML_DSA_87_PUBLIC_KEY_BYTES];
    let sig = vec![0x76_u8; ML_DSA_87_SIGNATURE_BYTES];
    let mldsa87 = SignatureSchemeId::MlDsa87.wire_code();

    let raw_empty = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        encoding: Vec::new(),
    };
    let raw_bad_version = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        encoding: vec![2_u8; PQ_KEY_COMMITMENT_INITIAL_ENCODED_BYTES],
    };
    let raw_truncated = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        encoding: prepend_v1_tag(vec![0_u8; 32]),
    };
    let raw_unknown_scheme = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        encoding: encode_versioned_raw_evm_frame(
            &init_schema,
            vec![FieldValue::Uint16(0x00FF), FieldValue::Bytes64(next)],
        ),
    };
    let raw_non_mldsa87 = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        encoding: encode_versioned_raw_evm_frame(
            &init_schema,
            vec![
                FieldValue::Uint16(SignatureSchemeId::MlDsa65.wire_code()),
                FieldValue::Bytes64(next),
            ],
        ),
    };
    let raw_zero_init = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        encoding: encode_versioned_raw_evm_frame(
            &init_schema,
            vec![FieldValue::Uint16(mldsa87), FieldValue::Bytes64(zero64)],
        ),
    };
    let raw_zero_new = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        encoding: encode_versioned_raw_evm_frame(
            &rot_schema,
            vec![
                FieldValue::Uint16(mldsa87),
                FieldValue::Bytes64(prev),
                FieldValue::Bytes64(zero64),
                FieldValue::Uint64(1),
                FieldValue::Bytes(pk.clone()),
                FieldValue::Bytes(sig.clone()),
            ],
        ),
    };
    let raw_zero_prev = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        encoding: encode_versioned_raw_evm_frame(
            &rot_schema,
            vec![
                FieldValue::Uint16(mldsa87),
                FieldValue::Bytes64(zero64),
                FieldValue::Bytes64(next),
                FieldValue::Uint64(1),
                FieldValue::Bytes(pk.clone()),
                FieldValue::Bytes(sig.clone()),
            ],
        ),
    };
    let raw_unchanged = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        encoding: encode_versioned_raw_evm_frame(
            &rot_schema,
            vec![
                FieldValue::Uint16(mldsa87),
                FieldValue::Bytes64(prev),
                FieldValue::Bytes64(prev),
                FieldValue::Uint64(1),
                FieldValue::Bytes(pk.clone()),
                FieldValue::Bytes(sig.clone()),
            ],
        ),
    };
    let raw_zero_nonce = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        encoding: encode_versioned_raw_evm_frame(
            &rot_schema,
            vec![
                FieldValue::Uint16(mldsa87),
                FieldValue::Bytes64(prev),
                FieldValue::Bytes64(next),
                FieldValue::Uint64(0),
                FieldValue::Bytes(pk.clone()),
                FieldValue::Bytes(sig.clone()),
            ],
        ),
    };
    let raw_zero_pk = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        encoding: encode_versioned_raw_evm_frame(
            &rot_schema,
            vec![
                FieldValue::Uint16(mldsa87),
                FieldValue::Bytes64(prev),
                FieldValue::Bytes64(next),
                FieldValue::Uint64(1),
                FieldValue::Bytes(vec![0_u8; ML_DSA_87_PUBLIC_KEY_BYTES]),
                FieldValue::Bytes(sig),
            ],
        ),
    };
    let raw_zero_sig = PqKeyCommitment {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        encoding: encode_versioned_raw_evm_frame(
            &rot_schema,
            vec![
                FieldValue::Uint16(mldsa87),
                FieldValue::Bytes64(prev),
                FieldValue::Bytes64(next),
                FieldValue::Uint64(1),
                FieldValue::Bytes(pk),
                FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
            ],
        ),
    };

    let init_receipt =
        build_pq_key_commitment_receipt_params(PqKeyCommitmentReceiptParamsOverrides {
            accepted_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        });
    let rot_receipt =
        build_pq_key_commitment_receipt_params(PqKeyCommitmentReceiptParamsOverrides {
            accepted_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        });

    // Act
    let mismatch_err = initial_product.decode_receipt(rot_receipt);
    let empty_err = raw_empty.decode_receipt(init_receipt);
    let bad_ver_err = raw_bad_version.decode_receipt(init_receipt);
    let codec_err = raw_truncated.decode_receipt(init_receipt);
    let unknown_scheme_err = raw_unknown_scheme.decode_receipt(init_receipt);
    let non_mldsa87_err = raw_non_mldsa87.decode_receipt(init_receipt);
    let zero_init_err = raw_zero_init.decode_receipt(init_receipt);
    let zero_new_err = raw_zero_new.decode_receipt(rot_receipt);
    let zero_prev_err = raw_zero_prev.decode_receipt(rot_receipt);
    let unchanged_err = raw_unchanged.decode_receipt(rot_receipt);
    let zero_nonce_err = raw_zero_nonce.decode_receipt(rot_receipt);
    let zero_pk_err = raw_zero_pk.decode_receipt(rot_receipt);
    let zero_sig_err = raw_zero_sig.decode_receipt(rot_receipt);
    let decoded_init = initial_product.decode_receipt(init_receipt);
    let decoded_rot = rotated_product.decode_receipt(rot_receipt);

    // Assert
    assert_eq!(
        mismatch_err,
        Err(KeyCommitmentError::PqKeyCommitmentFormMismatch {
            expected_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
    );
    assert_eq!(empty_err, Err(KeyCommitmentError::EmptyProductEncoding));
    assert_eq!(
        bad_ver_err,
        Err(KeyCommitmentError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        codec_err,
        Err(KeyCommitmentError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: 64,
                remaining_bytes: 0,
            }
        ))
    );
    assert_eq!(
        unknown_scheme_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::SignatureScheme,
            wire_code: 0x00FF,
        })
    );
    assert_eq!(
        non_mldsa87_err,
        Err(KeyCommitmentError::NonMlDsa87PqAnchorScheme {
            actual_scheme: SignatureSchemeId::MlDsa65,
        })
    );
    assert_eq!(zero_init_err, Err(KeyCommitmentError::ZeroPqKeyCommitment));
    assert_eq!(zero_new_err, Err(KeyCommitmentError::ZeroPqKeyCommitment));
    assert_eq!(
        zero_prev_err,
        Err(KeyCommitmentError::ZeroPreviousPqKeyCommitment)
    );
    assert_eq!(
        unchanged_err,
        Err(KeyCommitmentError::UnchangedRotatedPqKeyCommitment)
    );
    assert_eq!(
        zero_nonce_err,
        Err(KeyCommitmentError::ZeroExplicitRotationNonce)
    );
    assert_eq!(
        zero_pk_err,
        Err(KeyCommitmentError::ZeroRotationMlDsa87PublicKey)
    );
    assert_eq!(
        zero_sig_err,
        Err(KeyCommitmentError::ZeroRotationMlDsa87Signature)
    );
    assert_eq!(decoded_init, Ok(initial_view));
    assert_eq!(decoded_rot, Ok(rotated_view));
} // pq_key_commitment_decode_receipt_enforces_wire_and_x33_rotation_invariants
