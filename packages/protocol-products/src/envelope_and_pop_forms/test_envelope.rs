//! Unit tests for [`EnvelopeProduct`] encoding (`try_new`), `form_descriptor`, and receipt-decoder conformance (`decode_receipt`) across all eight recipient credential-delivery and `Q17g` pairwise secret-sync forms (`CR-04`, `IW-05`, `S32`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm, CredentialFormsDomain,
    CredentialFormsError,
};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};
use crate::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId, build_pq_key_commitment,
};

use super::mock::{
    DEFAULT_P384_COORD_X_BYTE, DEFAULT_P384_COORD_Y_BYTE, DEFAULT_ROOT_PQ_COMMITMENT_BYTE,
    canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes, canonical_p384_sec1_uncompressed_bytes,
    default_initial_pq_anchor,
};
use super::mock_envelope::{
    DEFAULT_AES_GCM_NONCE_BYTE, DEFAULT_ENV_C1_BYTE, DEFAULT_ENV_C2_BYTE, DEFAULT_ENV_D1_BYTE,
    DEFAULT_ENV_D2_BYTE, DEFAULT_MLKEM_CT_BYTE, DEFAULT_RECIPIENT_PK_DIGEST_BYTE,
    DEFAULT_TRANSCRIPT_DIGEST_BYTE, DEFAULT_WRAPPED_SECRETS_BYTE,
};
use super::mock_malformed::{NON_ZERO_BYTES64, ZERO_BYTES64, encode_raw_evm_frame};
use super::{
    AES_256_GCM_NONCE_BYTES, ElGamalBls12_381EnvelopeViewOverrides, EnvelopeAlgebraIdentifier,
    EnvelopeFormsDomain, EnvelopeFormsError, EnvelopeProduct,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeProductReceiptParamsOverrides, EnvelopeView, FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
    MAX_MLWE_ENVELOPE_CT_KEM_BYTES, MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
    MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, MlKem1024P384PairwiseEnvelopeViewOverrides,
    MlKem1024PairwiseEnvelopeViewOverrides, MlweCredentialEnvelopeViewOverrides,
    build_elgamal_bls12_381_envelope_view, build_envelope_product,
    build_envelope_product_constructor_params, build_envelope_product_receipt_params,
    build_ml_kem_1024_p384_pairwise_envelope_view, build_ml_kem_1024_pairwise_envelope_view,
    build_mlwe_credential_envelope_view,
};

/// Covers: CR-04, IW-05, S32, XA-01, BRANCH-ENVELOPE-ENCODE-VALID, BRANCH-ENVELOPE-DECODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: EnvelopeProduct::try_new encodes valid views across all eight closed EnvelopeProductFormDescriptor variants, exposes form_descriptor(), and round-trips identically through decode_receipt.
/// Arrange: valid EnvelopeProductConstructorParams built for every variant in EnvelopeProductFormDescriptor::ALL.
/// Act: invoke try_new, form_descriptor(), and decode_receipt() across all eight variants.
/// Assert: every try_new succeeds, form_descriptor() matches the arranged variant, and decode_receipt() returns the exact original EnvelopeView.
#[test]
fn envelope_product_encodes_and_round_trips_all_eight_form_variants() {
    // Arrange
    let params_list = EnvelopeProductFormDescriptor::ALL.map(|form| {
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        })
    });

    // Act
    for params in params_list {
        let expected_form = params.form_descriptor;
        let expected_view = params.view.clone();
        let product = EnvelopeProduct::try_new(params).expect("valid envelope encodes");
        let decoded = product
            .decode_receipt(build_envelope_product_receipt_params(
                EnvelopeProductReceiptParamsOverrides {
                    accepted_form: Some(expected_form),
                },
            ))
            .expect("valid envelope decodes");

        // Assert
        assert_eq!(product.form_descriptor(), expected_form);
        assert_eq!(decoded, expected_view);
    }
} // envelope_product_encodes_and_round_trips_all_eight_form_variants

/// Covers: CR-04, IW-05, S32, XA-01, BRANCH-ENVELOPE-ENCODE-FORM-MISMATCH, BRANCH-ENVELOPE-ENCODE-PAIRWISE-ANCHOR-OR-SELF-PAIR-REFUSAL, BRANCH-ENVELOPE-ENCODE-ZERO-COMPONENT, BRANCH-ENVELOPE-ENCODE-PADDING-OR-P384-REFUSAL, BRANCH-ENVELOPE-ENCODE-CODEC-REFUSAL
/// Contract: EnvelopeProduct::try_new refuses descriptor/view mismatches, inner ElGamal CredentialForm mismatches, rotated or self-paired root/reader PQ anchors on Q17g pairwise sync forms, zero digests/ciphertexts/nonces/points, dirty EIP-2537 padding, malformed SEC1 P-384 ephemeral keys, and out-of-bounds KEM/AEAD ciphertext lengths.
/// Arrange: outer-form mismatch params, inner CredentialForm mismatch params on ElGamalBls12_381AssetElGamal, rotated root anchor pairwise params, identical root == reader anchor pairwise params, zero nonce pairwise params, dirty EIP-2537 C_1 BLS12-381 params, bad-tag P-384 pairwise params, and 1023-byte ct_kem ModuleLwe params.
/// Act: invoke EnvelopeProduct::try_new on each invalid input.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant.
#[test]
fn envelope_try_new_refuses_form_anchor_self_pair_zero_padding_p384_and_codec_violations() {
    // Arrange
    let outer_mismatch =
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpAssetMlwe),
            view: Some(
                build_envelope_product_constructor_params(
                    EnvelopeProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
                        ),
                        view: None,
                    },
                )
                .view,
            ),
        });
    let inner_cf_mismatch =
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                    ..ElGamalBls12_381EnvelopeViewOverrides::default()
                }),
            )),
        });
    let rotated = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: None,
    });
    let non_init_root =
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_envelope_view(MlKem1024PairwiseEnvelopeViewOverrides {
                    root_pq_key_commitment: Some(rotated),
                    ..MlKem1024PairwiseEnvelopeViewOverrides::default()
                }),
            )),
        });
    let shared_anchor = default_initial_pq_anchor(DEFAULT_ROOT_PQ_COMMITMENT_BYTE);
    let self_paired =
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_envelope_view(MlKem1024PairwiseEnvelopeViewOverrides {
                    root_pq_key_commitment: Some(shared_anchor.clone()),
                    reader_pq_key_commitment: Some(shared_anchor),
                    ..MlKem1024PairwiseEnvelopeViewOverrides::default()
                }),
            )),
        });
    let zero_nonce =
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeView::MlKem1024PairwiseSecretSync(
                build_ml_kem_1024_pairwise_envelope_view(MlKem1024PairwiseEnvelopeViewOverrides {
                    aes_gcm_nonce: Some([0_u8; AES_256_GCM_NONCE_BYTES]),
                    ..MlKem1024PairwiseEnvelopeViewOverrides::default()
                }),
            )),
        });
    let mut dirty_c1 = canonical_eip2537_g1_bytes(DEFAULT_ENV_C1_BYTE);
    dirty_c1[0] = 0x40;
    let bad_pad =
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                    c1_g1: Some(dirty_c1),
                    ..ElGamalBls12_381EnvelopeViewOverrides::default()
                }),
            )),
        });
    let mut bad_p384_key = canonical_p384_sec1_uncompressed_bytes(
        DEFAULT_P384_COORD_X_BYTE,
        DEFAULT_P384_COORD_Y_BYTE,
    );
    bad_p384_key[0] = 0x03;
    let bad_p384 =
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeView::MlKem1024P384PairwiseSecretSync(
                build_ml_kem_1024_p384_pairwise_envelope_view(
                    MlKem1024P384PairwiseEnvelopeViewOverrides {
                        p384_ephemeral_public_key_sec1: Some(bad_p384_key),
                        ..MlKem1024P384PairwiseEnvelopeViewOverrides::default()
                    },
                ),
            )),
        });
    let bad_ct_kem =
        build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopeView::C12MpAssetMlwe(
                build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
                    kem_ciphertext_ct_kem: Some(vec![0x4D_u8; MIN_MLWE_ENVELOPE_CT_KEM_BYTES - 1]),
                    ..MlweCredentialEnvelopeViewOverrides::default()
                }),
            )),
        });

    // Act
    let r_outer = EnvelopeProduct::try_new(outer_mismatch);
    let r_inner_cf = EnvelopeProduct::try_new(inner_cf_mismatch);
    let r_non_init = EnvelopeProduct::try_new(non_init_root);
    let r_self_pair = EnvelopeProduct::try_new(self_paired);
    let r_zero = EnvelopeProduct::try_new(zero_nonce);
    let r_pad = EnvelopeProduct::try_new(bad_pad);
    let r_p384 = EnvelopeProduct::try_new(bad_p384);
    let r_codec = EnvelopeProduct::try_new(bad_ct_kem);

    // Assert
    assert_eq!(
        r_outer,
        Err(EnvelopeFormsError::EnvelopeProductFormMismatch {
            expected_form: EnvelopeProductFormDescriptor::C12MpAssetMlwe,
            actual_form: EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
        })
    );
    assert_eq!(
        r_inner_cf,
        Err(EnvelopeFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::BonehBoyenBn254Asset,
        })
    );
    assert_eq!(
        r_non_init,
        Err(EnvelopeFormsError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        r_self_pair,
        Err(EnvelopeFormsError::SelfPairingDeviceCommitmentRefused)
    );
    assert_eq!(r_zero, Err(EnvelopeFormsError::ZeroEnvelopeComponent));
    assert_eq!(
        r_pad,
        Err(EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        r_p384,
        Err(EnvelopeFormsError::InvalidP384UncompressedPublicKey {
            actual_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        })
    );
    assert_eq!(
        r_codec,
        Err(EnvelopeFormsError::CanonicalCodec(
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 4,
                min_bytes: MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
                max_bytes: MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
                actual_bytes: MIN_MLWE_ENVELOPE_CT_KEM_BYTES - 1,
            }
        ))
    );
} // envelope_try_new_refuses_form_anchor_self_pair_zero_padding_p384_and_codec_violations

/// Covers: CR-04, IW-05, S32, XA-01, BRANCH-ENVELOPE-DECODE-FORM-MISMATCH, BRANCH-ENVELOPE-DECODE-CODEC-REFUSAL, BRANCH-ENVELOPE-DECODE-HEADER-OR-IDENTITY-REFUSAL, BRANCH-ENVELOPE-DECODE-DOMAIN-INVARIANT-REFUSAL
/// Contract: EnvelopeProduct::decode_receipt refuses descriptor mismatches, truncated/corrupt ABI wire encodings, unknown or mismatched algebra and CredentialForm wire codes, incompatible (algebra, credential_form) pairs, zero digests, self-paired Q17g anchors, all-zero ciphertexts/points, dirty EIP-2537 padding, and malformed P-384 SEC1 keys.
/// Arrange: valid BLS12-381 product decoded under BN254, empty 0-byte BN254 product, and raw ABI frames carrying unknown algebra 0, unknown CredentialForm 0, incompatible (ElGamalBn254, C12MpAsset), compatible-but-wrong-algebra (ElGamalBls12_381, BonehBoyenBls12_381Asset) under BN254, wrong-scope (ElGamalBn254, BonehBoyenBn254Entitlement) under BN254 Asset, zero ParameterSetDigest, self-paired Q17g anchors, zero c1_g1, dirty EIP-2537 padding, and zero-Y P-384 SEC1 key.
/// Act: invoke decode_receipt on each malformed EnvelopeProduct.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant.
#[test]
fn envelope_decode_receipt_refuses_form_codec_header_compatibility_self_pair_and_domain_violations()
{
    // Arrange
    let bn_form = EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal;
    let bn_schema = bn_form.schema().expect("bn schema");
    let bls_form = EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal;
    let bls_schema = bls_form.schema().expect("bls schema");
    let pw_form = EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync;
    let pw_schema = pw_form.schema().expect("pw schema");

    let valid_bls = build_envelope_product(EnvelopeProductConstructorParamsOverrides::default());
    let bn_base = vec![
        FieldValue::Uint8(EnvelopeAlgebraIdentifier::ElGamalBn254.wire_code()),
        FieldValue::Uint8(CredentialForm::BonehBoyenBn254Asset.wire_code()),
        FieldValue::Bytes64(NON_ZERO_BYTES64),
        FieldValue::Bytes64([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(vec![DEFAULT_ENV_C1_BYTE; BN254_EIP196_G1_BYTES]),
        FieldValue::Bytes(vec![DEFAULT_ENV_C2_BYTE; BN254_EIP196_G1_BYTES]),
        FieldValue::Bytes(vec![DEFAULT_ENV_D1_BYTE; BN254_EIP197_G2_BYTES]),
        FieldValue::Bytes(vec![DEFAULT_ENV_D2_BYTE; BN254_EIP197_G2_BYTES]),
    ];

    let empty_bn = EnvelopeProduct {
        form_descriptor: bn_form,
        encoding: Vec::new(),
    };
    let mut f_unk_alg = bn_base.clone();
    f_unk_alg[0] = FieldValue::Uint8(0);
    let mut f_unk_cf = bn_base.clone();
    f_unk_cf[1] = FieldValue::Uint8(0);
    let mut f_incomp = bn_base.clone();
    f_incomp[1] = FieldValue::Uint8(CredentialForm::C12MpAsset.wire_code());
    let mut f_wrong_alg = bn_base.clone();
    f_wrong_alg[0] = FieldValue::Uint8(EnvelopeAlgebraIdentifier::ElGamalBls12_381.wire_code());
    f_wrong_alg[1] = FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code());
    let mut f_wrong_cf = bn_base.clone();
    f_wrong_cf[1] = FieldValue::Uint8(CredentialForm::BonehBoyenBn254Entitlement.wire_code());
    let mut f_zero_dig = bn_base.clone();
    f_zero_dig[2] = FieldValue::Bytes64(ZERO_BYTES64);
    let mut f_zero_c1 = bn_base;
    f_zero_c1[4] = FieldValue::Bytes(vec![0_u8; BN254_EIP196_G1_BYTES]);

    let mut dirty_bls_c1 = canonical_eip2537_g1_bytes(DEFAULT_ENV_C1_BYTE).to_vec();
    dirty_bls_c1[0] = 0x11;
    let dirty_bls = EnvelopeProduct {
        form_descriptor: bls_form,
        encoding: encode_raw_evm_frame(
            &bls_schema,
            vec![
                FieldValue::Uint8(EnvelopeAlgebraIdentifier::ElGamalBls12_381.wire_code()),
                FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes64([DEFAULT_RECIPIENT_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(dirty_bls_c1),
                FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_ENV_C2_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_ENV_D1_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_ENV_D2_BYTE).to_vec()),
            ],
        ),
    };

    let pw_base = vec![
        FieldValue::Uint8(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise.wire_code()),
        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
        FieldValue::Bytes64([DEFAULT_ROOT_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
        FieldValue::Bytes64([0xAC_u8; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes64([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(vec![
            DEFAULT_MLKEM_CT_BYTE;
            FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES
        ]),
        FieldValue::Bytes(canonical_p384_sec1_uncompressed_bytes(
            DEFAULT_P384_COORD_X_BYTE,
            DEFAULT_P384_COORD_Y_BYTE,
        )),
        FieldValue::Bytes(vec![DEFAULT_AES_GCM_NONCE_BYTE; AES_256_GCM_NONCE_BYTES]),
        FieldValue::Bytes(vec![
            DEFAULT_WRAPPED_SECRETS_BYTE;
            MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
        ]),
    ];
    let mut f_self_pair = pw_base.clone();
    f_self_pair[4] =
        FieldValue::Bytes64([DEFAULT_ROOT_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]);
    let mut zero_y_p384 = canonical_p384_sec1_uncompressed_bytes(
        DEFAULT_P384_COORD_X_BYTE,
        DEFAULT_P384_COORD_Y_BYTE,
    );
    zero_y_p384[49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES].fill(0);
    let mut f_bad_p384 = pw_base;
    f_bad_p384[7] = FieldValue::Bytes(zero_y_p384);

    let bn_receipt = build_envelope_product_receipt_params(EnvelopeProductReceiptParamsOverrides {
        accepted_form: Some(bn_form),
    });
    let bls_receipt =
        build_envelope_product_receipt_params(EnvelopeProductReceiptParamsOverrides {
            accepted_form: Some(bls_form),
        });
    let pw_receipt = build_envelope_product_receipt_params(EnvelopeProductReceiptParamsOverrides {
        accepted_form: Some(pw_form),
    });

    // Act
    let r_form = valid_bls.decode_receipt(bn_receipt);
    let r_empty = empty_bn.decode_receipt(bn_receipt);
    let r_unk_alg = (EnvelopeProduct {
        form_descriptor: bn_form,
        encoding: encode_raw_evm_frame(&bn_schema, f_unk_alg),
    })
    .decode_receipt(bn_receipt);
    let r_unk_cf = (EnvelopeProduct {
        form_descriptor: bn_form,
        encoding: encode_raw_evm_frame(&bn_schema, f_unk_cf),
    })
    .decode_receipt(bn_receipt);
    let r_incomp = (EnvelopeProduct {
        form_descriptor: bn_form,
        encoding: encode_raw_evm_frame(&bn_schema, f_incomp),
    })
    .decode_receipt(bn_receipt);
    let r_wrong_alg = (EnvelopeProduct {
        form_descriptor: bn_form,
        encoding: encode_raw_evm_frame(&bn_schema, f_wrong_alg),
    })
    .decode_receipt(bn_receipt);
    let r_wrong_cf = (EnvelopeProduct {
        form_descriptor: bn_form,
        encoding: encode_raw_evm_frame(&bn_schema, f_wrong_cf),
    })
    .decode_receipt(bn_receipt);
    let r_zero_dig = (EnvelopeProduct {
        form_descriptor: bn_form,
        encoding: encode_raw_evm_frame(&bn_schema, f_zero_dig),
    })
    .decode_receipt(bn_receipt);
    let r_zero_c1 = (EnvelopeProduct {
        form_descriptor: bn_form,
        encoding: encode_raw_evm_frame(&bn_schema, f_zero_c1),
    })
    .decode_receipt(bn_receipt);
    let r_dirty_bls = dirty_bls.decode_receipt(bls_receipt);
    let r_self_pair = (EnvelopeProduct {
        form_descriptor: pw_form,
        encoding: encode_raw_evm_frame(&pw_schema, f_self_pair),
    })
    .decode_receipt(pw_receipt);
    let r_bad_p384 = (EnvelopeProduct {
        form_descriptor: pw_form,
        encoding: encode_raw_evm_frame(&pw_schema, f_bad_p384),
    })
    .decode_receipt(pw_receipt);

    // Assert
    assert_eq!(
        r_form,
        Err(EnvelopeFormsError::EnvelopeProductFormMismatch {
            expected_form: bn_form,
            actual_form: bls_form,
        })
    );
    assert_eq!(
        r_empty,
        Err(EnvelopeFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 320,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        r_unk_alg,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code: 0,
        })
    );
    assert_eq!(
        r_unk_cf,
        Err(EnvelopeFormsError::CredentialForms(
            CredentialFormsError::UnknownWireCode {
                domain: CredentialFormsDomain::CredentialForm,
                wire_code: 0,
            }
        ))
    );
    assert_eq!(
        r_incomp,
        Err(EnvelopeFormsError::IncompatibleCredentialFormForAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            credential_form: CredentialForm::C12MpAsset,
        })
    );
    assert_eq!(
        r_wrong_alg,
        Err(EnvelopeFormsError::EnvelopeAlgebraMismatch {
            expected_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            actual_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        })
    );
    assert_eq!(
        r_wrong_cf,
        Err(EnvelopeFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBn254Asset,
            actual_form: CredentialForm::BonehBoyenBn254Entitlement,
        })
    );
    assert_eq!(
        r_zero_dig,
        Err(EnvelopeFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroParameterSetDigest
        ))
    );
    assert_eq!(r_zero_c1, Err(EnvelopeFormsError::ZeroEnvelopeComponent));
    assert_eq!(
        r_dirty_bls,
        Err(EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        r_self_pair,
        Err(EnvelopeFormsError::SelfPairingDeviceCommitmentRefused)
    );
    assert_eq!(
        r_bad_p384,
        Err(EnvelopeFormsError::InvalidP384UncompressedPublicKey {
            actual_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        })
    );
} // envelope_decode_receipt_refuses_form_codec_header_compatibility_self_pair_and_domain_violations
