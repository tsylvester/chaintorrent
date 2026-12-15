//! Unit tests for [`EnvelopeSecretKeyProduct`] encoding (`try_new`), `form_descriptor`, borrow-decoding receipt conformance (`decode_receipt`), and `IW-05@v2` custody-class persistence gating (`expose_for_custody`) across all seven forms (`CR-04@v2`, `IW-05@v2`, `LC-08@v2`, `S32@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::PAIRING_SCALAR_BYTES;
use crate::deployment_identity::DeploymentIdentityError;
use crate::key_commitment::{
    KeyCommitmentError, PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    SignatureSchemeId, build_pq_key_commitment,
};

use super::mock_malformed::{
    NON_ZERO_BYTES64, ZERO_BYTES64, encode_versioned_raw_evm_frame, prepend_v1_tag,
    wrap_raw_secret_bytes,
};
use super::mock_secret_key::{wrap_ephemeral_pairing_secret, wrap_recipient_envelope_secret};
use super::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, ElGamalRecipientSecretKeyViewOverrides,
    EnvelopeAlgebraIdentifier, EnvelopeFormsDomain, EnvelopeFormsError,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyProductReceiptParamsOverrides, EnvelopeSecretKeyView,
    FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES, MAX_MLWE_SECRET_KEY_BYTES,
    MIN_MLWE_SECRET_KEY_BYTES, MlKem1024PairwiseSecretKeyViewOverrides,
    MlweEnvelopeSecretKeyViewOverrides, build_elgamal_recipient_secret_key_view,
    build_envelope_secret_key_product, build_envelope_secret_key_product_constructor_params,
    build_envelope_secret_key_product_receipt_params, build_ml_kem_1024_pairwise_secret_key_view,
    build_mlwe_envelope_secret_key_view,
};

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, XA-01@v2, BRANCH-SECRET-KEY-ENCODE-VALID@v2, BRANCH-SECRET-KEY-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR, BRANCH-SECRET-KEY-EXPOSE-FOR-CUSTODY-ADMITTED-RECIPIENT@v2, BRANCH-SECRET-KEY-EXPOSE-FOR-CUSTODY-REFUSED-PAIRWISE-MEMORY-ONLY
/// Contract: EnvelopeSecretKeyProduct::try_new encodes all seven closed EnvelopeSecretKeyFormDescriptor variants (including Category 5 and Category 3 Module-LWE) with V1 framing, round-trips through borrow-decoding decode_receipt, admits expose_for_custody with exact canonical byte equality on all 5 CustodyProtected recipient forms, and refuses expose_for_custody with MemoryOnlySecretPersistenceRefused(EphemeralPairingSecret) on both Q17g pairwise forms.
/// Arrange: valid EnvelopeSecretKeyProductConstructorParams across all seven EnvelopeSecretKeyFormDescriptor::ALL variants.
/// Act: construct each EnvelopeSecretKeyProduct via try_new, inspect form_descriptor(), invoke decode_receipt(), and invoke expose_for_custody().
/// Assert: every product preserves form_descriptor() and round-trips its exact EnvelopeSecretKeyView; all 5 recipient products return Ok(exact_encoded_bytes) from expose_for_custody(), and both Q17g pairwise products return Err(SecretWrapper(MemoryOnlySecretPersistenceRefused { material_kind: EphemeralPairingSecret })).
#[test]
fn secret_key_product_round_trips_all_seven_forms_and_gates_custody_by_recipient_vs_pairwise_role()
{
    // Arrange
    let params_list = EnvelopeSecretKeyFormDescriptor::ALL.map(|form| {
        build_envelope_secret_key_product_constructor_params(
            EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        )
    });

    // Act
    for params in params_list {
        let expected_form = params.form_descriptor;
        let expected_view = params.view.clone();
        let product = EnvelopeSecretKeyProduct::try_new(params).expect("valid secret key encodes");
        let observed_form = product.form_descriptor();
        let decoded = product
            .decode_receipt(build_envelope_secret_key_product_receipt_params(
                EnvelopeSecretKeyProductReceiptParamsOverrides {
                    accepted_form: Some(expected_form),
                },
            ))
            .expect("valid secret key decodes");
        let custody = product.expose_for_custody();

        // Assert
        assert_eq!(observed_form, expected_form);
        assert_eq!(decoded, expected_view);
        if expected_form
            .envelope_algebra()
            .is_recipient_delivery_algebra()
        {
            assert_eq!(custody, Ok(product.encoding.expose_secret_bytes()));
        } else {
            assert_eq!(
                custody,
                Err(EnvelopeFormsError::SecretWrapper(
                    SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                        material_kind: SecretMaterialKind::EphemeralPairingSecret,
                    }
                ))
            );
        }
    }
} // secret_key_product_round_trips_all_seven_forms_and_gates_custody_by_recipient_vs_pairwise_role

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, BRANCH-SECRET-KEY-ENCODE-FORM-MISMATCH@v2, BRANCH-SECRET-KEY-ENCODE-NON-INITIAL-PQ-ANCHOR, BRANCH-SECRET-KEY-ENCODE-MATERIAL-KIND-MISMATCH@v2, BRANCH-SECRET-KEY-ENCODE-LENGTH-OUT-OF-BOUNDS@v2, BRANCH-SECRET-KEY-ENCODE-ZERO-OR-DUPLICATE-SCALARS@v2
/// Contract: EnvelopeSecretKeyProduct::try_new refuses descriptor/view mismatches, rotated PQ anchors on pairwise forms, misclassified SecretMaterialKind wrappers, out-of-bounds secret byte widths, all-zero secret components, and shared ElGamal scalars (scalar_x == scalar_y).
/// Arrange: mismatched constructor params (ModuleLweCat5Recipient vs ModuleLweCat3Recipient), rotated-anchor pairwise params, EphemeralPairingSecret-wrapped recipient params, 255-byte undersized Module-LWE secret params, 31-byte ElGamal scalar params, all-zero ElGamal scalar params, and duplicate scalar_x == scalar_y ElGamal params.
/// Act: invoke EnvelopeSecretKeyProduct::try_new on each invalid input.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant.
#[test]
fn secret_key_try_new_refuses_mismatch_non_initial_material_length_zero_and_duplicate_scalars() {
    // Arrange
    let mismatch = build_envelope_secret_key_product_constructor_params(
        EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
            view: Some(
                build_envelope_secret_key_product_constructor_params(
                    EnvelopeSecretKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
                        ),
                        view: None,
                    },
                )
                .view,
            ),
        },
    );
    let rotated = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: None,
    });
    let non_initial = build_envelope_secret_key_product_constructor_params(
        EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
                build_ml_kem_1024_pairwise_secret_key_view(
                    MlKem1024PairwiseSecretKeyViewOverrides {
                        reader_pq_key_commitment: Some(rotated),
                        decapsulation_key_dk: None,
                    },
                ),
            )),
        },
    );
    let bad_material = build_envelope_secret_key_product_constructor_params(
        EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeSecretKeyView::ModuleLweCat5Recipient(
                build_mlwe_envelope_secret_key_view(MlweEnvelopeSecretKeyViewOverrides {
                    short_secret_s_b: Some(wrap_ephemeral_pairing_secret(vec![
                        0x31_u8;
                        MIN_MLWE_SECRET_KEY_BYTES
                    ])),
                    ..MlweEnvelopeSecretKeyViewOverrides::default()
                }),
            )),
        },
    );
    let bad_mlwe_len = build_envelope_secret_key_product_constructor_params(
        EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeSecretKeyView::ModuleLweCat3Recipient(
                build_mlwe_envelope_secret_key_view(MlweEnvelopeSecretKeyViewOverrides {
                    short_secret_s_b: Some(wrap_recipient_envelope_secret(vec![
                        0x31_u8;
                        MIN_MLWE_SECRET_KEY_BYTES
                            - 1
                    ])),
                    ..MlweEnvelopeSecretKeyViewOverrides::default()
                }),
            )),
        },
    );
    let bad_scalar_len = build_envelope_secret_key_product_constructor_params(
        EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeSecretKeyView::ElGamalBn254Recipient(
                build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                    scalar_x: Some(wrap_recipient_envelope_secret(vec![0x42_u8; 31])),
                    ..ElGamalRecipientSecretKeyViewOverrides::default()
                }),
            )),
        },
    );
    let zero_scalar = build_envelope_secret_key_product_constructor_params(
        EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                    scalar_y: Some(wrap_recipient_envelope_secret(vec![
                        0_u8;
                        PAIRING_SCALAR_BYTES
                    ])),
                    ..ElGamalRecipientSecretKeyViewOverrides::default()
                }),
            )),
        },
    );
    let dup_scalars = build_envelope_secret_key_product_constructor_params(
        EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                    scalar_x: Some(wrap_recipient_envelope_secret(vec![
                        0x77_u8;
                        PAIRING_SCALAR_BYTES
                    ])),
                    scalar_y: Some(wrap_recipient_envelope_secret(vec![
                        0x77_u8;
                        PAIRING_SCALAR_BYTES
                    ])),
                    ..ElGamalRecipientSecretKeyViewOverrides::default()
                }),
            )),
        },
    );

    // Act
    let r_mismatch = EnvelopeSecretKeyProduct::try_new(mismatch);
    let r_non_init = EnvelopeSecretKeyProduct::try_new(non_initial);
    let r_material = EnvelopeSecretKeyProduct::try_new(bad_material);
    let r_mlwe_len = EnvelopeSecretKeyProduct::try_new(bad_mlwe_len);
    let r_scalar_len = EnvelopeSecretKeyProduct::try_new(bad_scalar_len);
    let r_zero = EnvelopeSecretKeyProduct::try_new(zero_scalar);
    let r_dup = EnvelopeSecretKeyProduct::try_new(dup_scalars);

    // Assert
    assert_eq!(
        r_mismatch,
        Err(EnvelopeFormsError::EnvelopeSecretKeyFormMismatch {
            expected_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            actual_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
        })
    );
    assert_eq!(
        r_non_init,
        Err(EnvelopeFormsError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        r_material,
        Err(EnvelopeFormsError::EnvelopeSecretKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::RecipientEnvelopeSecret,
            actual_kind: SecretMaterialKind::EphemeralPairingSecret,
        })
    );
    assert_eq!(
        r_mlwe_len,
        Err(EnvelopeFormsError::EnvelopeSecretKeyByteLengthOutOfBounds {
            min_bytes: MIN_MLWE_SECRET_KEY_BYTES,
            max_bytes: MAX_MLWE_SECRET_KEY_BYTES,
            actual_bytes: MIN_MLWE_SECRET_KEY_BYTES - 1,
        })
    );
    assert_eq!(
        r_scalar_len,
        Err(EnvelopeFormsError::EnvelopeSecretKeyByteLengthOutOfBounds {
            min_bytes: PAIRING_SCALAR_BYTES,
            max_bytes: PAIRING_SCALAR_BYTES,
            actual_bytes: 31,
        })
    );
    assert_eq!(
        r_zero,
        Err(EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent)
    );
    assert_eq!(
        r_dup,
        Err(EnvelopeFormsError::DuplicateElGamalSecretScalars)
    );
} // secret_key_try_new_refuses_mismatch_non_initial_material_length_zero_and_duplicate_scalars

/// Covers: CR-04@v2, IW-05@v2, XA-01@v2, BRANCH-SECRET-KEY-DECODE-FORM-MISMATCH@v2, BRANCH-SECRET-KEY-DECODE-WRAPPER-MATERIAL-REFUSAL@v2, BRANCH-SECRET-KEY-DECODE-UNSUPPORTED-VERSION, BRANCH-SECRET-KEY-DECODE-CODEC-REFUSAL@v2, BRANCH-SECRET-KEY-DECODE-HEADER-OR-INVARIANT-REFUSAL@v2
/// Contract: EnvelopeSecretKeyProduct::decode_receipt refuses descriptor mismatches, outer SecretWrapper material-kind mismatches, unsupported leading encoding-version wire bytes, truncated V1-prefixed wire frames inside SecretWrapper, unknown or mismatched algebra wire tags, zero suite/anchor commitments, all-zero decoded secret slices, and equal ElGamal scalars.
/// Arrange: valid ElGamalBls12_381Recipient product decoded under ElGamalBn254Recipient, EphemeralPairingSecret-wrapped recipient bytes, unsupported version-2 SecretWrapper product, V1-prefixed 16-byte truncated SecretWrapper product, and V1-prefixed raw ABI frames carrying unknown algebra code 0, mismatched algebra code 3, zero suite_id, zero PQ anchor, zero scalar_x, and duplicate scalar_x == scalar_y.
/// Act: invoke decode_receipt on each malformed EnvelopeSecretKeyProduct.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant (including UnsupportedEncodingVersion and TruncatedField).
#[test]
fn secret_key_decode_receipt_refuses_form_wrapper_version_codec_header_and_invariant_violations() {
    // Arrange
    let bls_form = EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient;
    let bls_schema = bls_form.schema().expect("schema");
    let pw_form = EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral;
    let pw_schema = pw_form.schema().expect("schema");

    let valid_bls = build_envelope_secret_key_product(
        EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
    );
    let wrong_wrapper_kind = EnvelopeSecretKeyProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::EphemeralPairingSecret,
            vec![0x11_u8; ELGAMAL_SECRET_KEY_ENCODED_BYTES],
        ),
    };
    let unsupported_ver = EnvelopeSecretKeyProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::RecipientEnvelopeSecret,
            vec![2_u8; ELGAMAL_SECRET_KEY_ENCODED_BYTES],
        ),
    };
    let truncated_16 = EnvelopeSecretKeyProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::RecipientEnvelopeSecret,
            prepend_v1_tag(vec![0xAA_u8; 16]),
        ),
    };
    let unknown_alg = EnvelopeSecretKeyProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::RecipientEnvelopeSecret,
            encode_versioned_raw_evm_frame(
                &bls_schema,
                vec![
                    FieldValue::Uint8(0),
                    FieldValue::Bytes64(NON_ZERO_BYTES64),
                    FieldValue::Bytes32([0x42_u8; PAIRING_SCALAR_BYTES]),
                    FieldValue::Bytes32([0x53_u8; PAIRING_SCALAR_BYTES]),
                ],
            ),
        ),
    };
    let wrong_alg = EnvelopeSecretKeyProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::RecipientEnvelopeSecret,
            encode_versioned_raw_evm_frame(
                &bls_schema,
                vec![
                    FieldValue::Uint8(EnvelopeAlgebraIdentifier::ElGamalBn254.wire_code()),
                    FieldValue::Bytes64(NON_ZERO_BYTES64),
                    FieldValue::Bytes32([0x42_u8; PAIRING_SCALAR_BYTES]),
                    FieldValue::Bytes32([0x53_u8; PAIRING_SCALAR_BYTES]),
                ],
            ),
        ),
    };
    let zero_suite = EnvelopeSecretKeyProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::RecipientEnvelopeSecret,
            encode_versioned_raw_evm_frame(
                &bls_schema,
                vec![
                    FieldValue::Uint8(bls_form.envelope_algebra().wire_code()),
                    FieldValue::Bytes64(ZERO_BYTES64),
                    FieldValue::Bytes32([0x42_u8; PAIRING_SCALAR_BYTES]),
                    FieldValue::Bytes32([0x53_u8; PAIRING_SCALAR_BYTES]),
                ],
            ),
        ),
    };
    let zero_pq = EnvelopeSecretKeyProduct {
        form_descriptor: pw_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::EphemeralPairingSecret,
            encode_versioned_raw_evm_frame(
                &pw_schema,
                vec![
                    FieldValue::Uint8(pw_form.envelope_algebra().wire_code()),
                    FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                    FieldValue::Bytes64(ZERO_BYTES64),
                    FieldValue::Bytes(vec![0x64_u8; FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES]),
                ],
            ),
        ),
    };
    let zero_secret = EnvelopeSecretKeyProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::RecipientEnvelopeSecret,
            encode_versioned_raw_evm_frame(
                &bls_schema,
                vec![
                    FieldValue::Uint8(bls_form.envelope_algebra().wire_code()),
                    FieldValue::Bytes64(NON_ZERO_BYTES64),
                    FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
                    FieldValue::Bytes32([0x53_u8; PAIRING_SCALAR_BYTES]),
                ],
            ),
        ),
    };
    let dup_scalars = EnvelopeSecretKeyProduct {
        form_descriptor: bls_form,
        encoding: wrap_raw_secret_bytes(
            SecretMaterialKind::RecipientEnvelopeSecret,
            encode_versioned_raw_evm_frame(
                &bls_schema,
                vec![
                    FieldValue::Uint8(bls_form.envelope_algebra().wire_code()),
                    FieldValue::Bytes64(NON_ZERO_BYTES64),
                    FieldValue::Bytes32([0x42_u8; PAIRING_SCALAR_BYTES]),
                    FieldValue::Bytes32([0x42_u8; PAIRING_SCALAR_BYTES]),
                ],
            ),
        ),
    };

    // Act
    let r_form = valid_bls.decode_receipt(build_envelope_secret_key_product_receipt_params(
        EnvelopeSecretKeyProductReceiptParamsOverrides {
            accepted_form: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
        },
    ));
    let bls_receipt = build_envelope_secret_key_product_receipt_params(
        EnvelopeSecretKeyProductReceiptParamsOverrides {
            accepted_form: Some(bls_form),
        },
    );
    let pw_receipt = build_envelope_secret_key_product_receipt_params(
        EnvelopeSecretKeyProductReceiptParamsOverrides {
            accepted_form: Some(pw_form),
        },
    );
    let r_wrap = wrong_wrapper_kind.decode_receipt(bls_receipt);
    let r_ver = unsupported_ver.decode_receipt(bls_receipt);
    let r_trunc = truncated_16.decode_receipt(bls_receipt);
    let r_unk = unknown_alg.decode_receipt(bls_receipt);
    let r_alg = wrong_alg.decode_receipt(bls_receipt);
    let r_suite = zero_suite.decode_receipt(bls_receipt);
    let r_pq = zero_pq.decode_receipt(pw_receipt);
    let r_zero = zero_secret.decode_receipt(bls_receipt);
    let r_dup = dup_scalars.decode_receipt(bls_receipt);

    // Assert
    assert_eq!(
        r_form,
        Err(EnvelopeFormsError::EnvelopeSecretKeyFormMismatch {
            expected_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            actual_form: bls_form,
        })
    );
    assert_eq!(
        r_wrap,
        Err(EnvelopeFormsError::EnvelopeSecretKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::RecipientEnvelopeSecret,
            actual_kind: SecretMaterialKind::EphemeralPairingSecret,
        })
    );
    assert_eq!(
        r_ver,
        Err(EnvelopeFormsError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        r_trunc,
        Err(EnvelopeFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 16,
            }
        ))
    );
    assert_eq!(
        r_unk,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code: 0,
        })
    );
    assert_eq!(
        r_alg,
        Err(EnvelopeFormsError::EnvelopeAlgebraMismatch {
            expected_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            actual_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
        })
    );
    assert_eq!(
        r_suite,
        Err(EnvelopeFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroCompatibilitySuiteId
        ))
    );
    assert_eq!(
        r_pq,
        Err(EnvelopeFormsError::KeyCommitment(
            KeyCommitmentError::ZeroPqKeyCommitment
        ))
    );
    assert_eq!(
        r_zero,
        Err(EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent)
    );
    assert_eq!(
        r_dup,
        Err(EnvelopeFormsError::DuplicateElGamalSecretScalars)
    );
} // secret_key_decode_receipt_refuses_form_wrapper_version_codec_header_and_invariant_violations
