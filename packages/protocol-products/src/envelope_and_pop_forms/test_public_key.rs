//! Unit tests for [`EnvelopePublicKeyProduct`] encoding (`try_new`), `form_descriptor`, and receipt-decoder conformance (`decode_receipt`) across all seven recipient and `Q17g` pairwise forms (`CR-04@v2`, `IW-05@v2`, `LC-08@v2`, `S32@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::BLS12_381_EIP2537_G1_BYTES;
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};
use crate::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, KeyCommitmentError,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_pq_key_commitment,
};

use super::mock::{
    DEFAULT_BLS_PK1_G1_BYTE, DEFAULT_BLS_PK2_G2_BYTE, DEFAULT_FIPS203_COEFF,
    DEFAULT_FIPS203_RHO_SEED_BYTE, DEFAULT_P384_COORD_X_BYTE, DEFAULT_P384_COORD_Y_BYTE,
    canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes, canonical_fips203_ek_bytes,
    canonical_p384_sec1_uncompressed_bytes, pack_fips203_coeff_pair,
};
use super::mock_malformed::{NON_ZERO_BYTES64, ZERO_BYTES64, encode_versioned_raw_evm_frame};
use super::{
    ElGamalBls12_381PublicKeyViewOverrides, EnvelopeAlgebraIdentifier, EnvelopeFormsDomain,
    EnvelopeFormsEncodingVersion, EnvelopeFormsError, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopePublicKeyProductReceiptParamsOverrides, EnvelopePublicKeyView,
    FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES, FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES,
    FIPS203_ML_KEM_FIELD_MODULUS_Q, MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
    MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MLWE_MATRIX_SEED_B_BYTES,
    MlKem1024P384PairwisePublicKeyViewOverrides, MlKem1024PairwisePublicKeyViewOverrides,
    MlweEnvelopePublicKeyViewOverrides, build_elgamal_bls12_381_public_key_view,
    build_envelope_public_key_product, build_envelope_public_key_product_constructor_params,
    build_envelope_public_key_product_receipt_params,
    build_ml_kem_1024_p384_pairwise_public_key_view, build_ml_kem_1024_pairwise_public_key_view,
    build_mlwe_envelope_public_key_view,
};

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, XA-01@v2, BRANCH-PUBLIC-KEY-ENCODE-VALID@v2, BRANCH-PUBLIC-KEY-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: EnvelopePublicKeyProduct::try_new encodes valid views across all seven closed EnvelopePublicKeyFormDescriptor variants (including Category 5 and Category 3 Module-LWE) with V1 framing, exposes form_descriptor without exposing raw bytes, and round-trips identically through decode_receipt.
/// Arrange: valid EnvelopePublicKeyProductConstructorParams built for every variant in EnvelopePublicKeyFormDescriptor::ALL.
/// Act: invoke try_new, form_descriptor(), and decode_receipt() for all seven form descriptors.
/// Assert: every try_new succeeds, form_descriptor() equals the arranged descriptor, and decode_receipt() returns the exact original EnvelopePublicKeyView.
#[test]
fn public_key_product_encodes_and_round_trips_all_seven_form_variants() {
    // Arrange
    let params_list = EnvelopePublicKeyFormDescriptor::ALL.map(|form| {
        build_envelope_public_key_product_constructor_params(
            EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        )
    });

    // Act
    let round_trips = params_list.map(|params| {
        let expected_form = params.form_descriptor;
        let expected_view = params.view.clone();
        let product = EnvelopePublicKeyProduct::try_new(params).expect("valid public key encodes");
        let observed_form = product.form_descriptor();
        let decoded = product
            .decode_receipt(build_envelope_public_key_product_receipt_params(
                EnvelopePublicKeyProductReceiptParamsOverrides {
                    accepted_form: Some(expected_form),
                },
            ))
            .expect("valid public key decodes");
        (observed_form == expected_form) && (decoded == expected_view)
    });

    // Assert
    assert_eq!(round_trips, [true; 7]);
} // public_key_product_encodes_and_round_trips_all_seven_form_variants

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, XA-01@v2, BRANCH-PUBLIC-KEY-ENCODE-FORM-MISMATCH@v2, BRANCH-PUBLIC-KEY-ENCODE-NON-INITIAL-PQ-ANCHOR, BRANCH-PUBLIC-KEY-ENCODE-ZERO-COMPONENT@v2, BRANCH-PUBLIC-KEY-ENCODE-NON-CANONICAL-EIP2537-PADDING, BRANCH-PUBLIC-KEY-ENCODE-FIPS203-OR-P384-REFUSAL@v2, BRANCH-PUBLIC-KEY-ENCODE-CODEC-REFUSAL@v2
/// Contract: EnvelopePublicKeyProduct::try_new refuses descriptor/view mismatches (including Category 5 vs Category 3 Module-LWE), rotated PQ anchors on Q17g pairwise forms, all-zero seeds/vectors/points/FIPS203 rho seeds, dirty EIP-2537 top-16 padding, wrong-length or >=3329 FIPS 203 ek payloads, malformed SEC1 P-384 public keys, and out-of-bounds Module-LWE t_B slices.
/// Arrange: mismatched constructor params (ModuleLweCat5Recipient vs ModuleLweCat3Recipient), rotated PqKeyCommitment pairwise params, zero-seed ModuleLweCat5 params, zero-rho FIPS 203 params, dirty-padding BLS12-381 params, wrong-length and >=3329 coefficient FIPS 203 params, bad-tag and zero-Y P-384 params, and 1023-byte undersized t_B ModuleLweCat3 params.
/// Act: invoke EnvelopePublicKeyProduct::try_new on each invalid input.
/// Assert: each call fails with its exact whole EnvelopeFormsError variant.
#[test]
fn public_key_try_new_refuses_mismatched_non_initial_zero_non_canonical_and_out_of_bounds_inputs() {
    // Arrange
    let mismatched = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
            view: Some(
                build_envelope_public_key_product_constructor_params(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                        ),
                        view: None,
                    },
                )
                .view,
            ),
        },
    );
    let rotated_anchor = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
        view: None,
    });
    let non_initial = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                build_ml_kem_1024_pairwise_public_key_view(
                    MlKem1024PairwisePublicKeyViewOverrides {
                        reader_pq_key_commitment: Some(rotated_anchor),
                        encapsulation_key_ek: None,
                    },
                ),
            )),
        },
    );
    let zero_seed = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::ModuleLweCat5Recipient(
                build_mlwe_envelope_public_key_view(MlweEnvelopePublicKeyViewOverrides {
                    matrix_seed_b: Some([0_u8; MLWE_MATRIX_SEED_B_BYTES]),
                    ..MlweEnvelopePublicKeyViewOverrides::default()
                }),
            )),
        },
    );
    let mut ek_zero_rho =
        canonical_fips203_ek_bytes(DEFAULT_FIPS203_COEFF, DEFAULT_FIPS203_RHO_SEED_BYTE);
    ek_zero_rho[FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES..].fill(0);
    let zero_rho = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                build_ml_kem_1024_pairwise_public_key_view(
                    MlKem1024PairwisePublicKeyViewOverrides {
                        reader_pq_key_commitment: None,
                        encapsulation_key_ek: Some(ek_zero_rho),
                    },
                ),
            )),
        },
    );
    let mut dirty_g1 = canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE);
    dirty_g1[0] = 0x01;
    let bad_padding = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    pk1_g1: Some(dirty_g1),
                    ..ElGamalBls12_381PublicKeyViewOverrides::default()
                }),
            )),
        },
    );
    let bad_ek_len = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                build_ml_kem_1024_pairwise_public_key_view(
                    MlKem1024PairwisePublicKeyViewOverrides {
                        reader_pq_key_commitment: None,
                        encapsulation_key_ek: Some(vec![0x11_u8; 1_500]),
                    },
                ),
            )),
        },
    );
    let mut ek_bad_coeff =
        canonical_fips203_ek_bytes(DEFAULT_FIPS203_COEFF, DEFAULT_FIPS203_RHO_SEED_BYTE);
    let bad_triple = pack_fips203_coeff_pair(DEFAULT_FIPS203_COEFF, FIPS203_ML_KEM_FIELD_MODULUS_Q);
    ek_bad_coeff[3..6].copy_from_slice(&bad_triple);
    let bad_ek_coeff = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                build_ml_kem_1024_pairwise_public_key_view(
                    MlKem1024PairwisePublicKeyViewOverrides {
                        reader_pq_key_commitment: None,
                        encapsulation_key_ek: Some(ek_bad_coeff),
                    },
                ),
            )),
        },
    );
    let mut p384_bad_tag = canonical_p384_sec1_uncompressed_bytes(
        DEFAULT_P384_COORD_X_BYTE,
        DEFAULT_P384_COORD_Y_BYTE,
    );
    p384_bad_tag[0] = 0x02;
    let bad_p384 = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(
                build_ml_kem_1024_p384_pairwise_public_key_view(
                    MlKem1024P384PairwisePublicKeyViewOverrides {
                        p384_public_key_sec1: Some(p384_bad_tag),
                        ..MlKem1024P384PairwisePublicKeyViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let mut p384_zero_y = canonical_p384_sec1_uncompressed_bytes(
        DEFAULT_P384_COORD_X_BYTE,
        DEFAULT_P384_COORD_Y_BYTE,
    );
    p384_zero_y[49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES].fill(0);
    let zero_y_p384 = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(
                build_ml_kem_1024_p384_pairwise_public_key_view(
                    MlKem1024P384PairwisePublicKeyViewOverrides {
                        p384_public_key_sec1: Some(p384_zero_y),
                        ..MlKem1024P384PairwisePublicKeyViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let undersized_tb = build_envelope_public_key_product_constructor_params(
        EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(EnvelopePublicKeyView::ModuleLweCat3Recipient(
                build_mlwe_envelope_public_key_view(MlweEnvelopePublicKeyViewOverrides {
                    public_vector_t_b: Some(vec![0x24_u8; MIN_MLWE_PUBLIC_VECTOR_TB_BYTES - 1]),
                    ..MlweEnvelopePublicKeyViewOverrides::default()
                }),
            )),
        },
    );

    // Act
    let r_mismatch = EnvelopePublicKeyProduct::try_new(mismatched);
    let r_non_init = EnvelopePublicKeyProduct::try_new(non_initial);
    let r_zero_seed = EnvelopePublicKeyProduct::try_new(zero_seed);
    let r_zero_rho = EnvelopePublicKeyProduct::try_new(zero_rho);
    let r_padding = EnvelopePublicKeyProduct::try_new(bad_padding);
    let r_ek_len = EnvelopePublicKeyProduct::try_new(bad_ek_len);
    let r_ek_coeff = EnvelopePublicKeyProduct::try_new(bad_ek_coeff);
    let r_p384 = EnvelopePublicKeyProduct::try_new(bad_p384);
    let r_p384_zero_y = EnvelopePublicKeyProduct::try_new(zero_y_p384);
    let r_codec = EnvelopePublicKeyProduct::try_new(undersized_tb);

    // Assert
    assert_eq!(
        r_mismatch,
        Err(EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
            expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            actual_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
        })
    );
    assert_eq!(
        r_non_init,
        Err(EnvelopeFormsError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(r_zero_seed, Err(EnvelopeFormsError::ZeroPublicKeyComponent));
    assert_eq!(r_zero_rho, Err(EnvelopeFormsError::ZeroPublicKeyComponent));
    assert_eq!(
        r_padding,
        Err(EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        r_ek_len,
        Err(EnvelopeFormsError::InvalidFips203EncapsulationKeyLength {
            expected_bytes: FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
            actual_bytes: 1_500,
        })
    );
    assert_eq!(
        r_ek_coeff,
        Err(
            EnvelopeFormsError::NonCanonicalFips203EncapsulationKeyCoefficient {
                coefficient_index: 3,
                coefficient_value: FIPS203_ML_KEM_FIELD_MODULUS_Q,
            }
        )
    );
    assert_eq!(
        r_p384,
        Err(EnvelopeFormsError::InvalidP384UncompressedPublicKey {
            actual_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        })
    );
    assert_eq!(
        r_p384_zero_y,
        Err(EnvelopeFormsError::InvalidP384UncompressedPublicKey {
            actual_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        })
    );
    assert_eq!(
        r_codec,
        Err(EnvelopeFormsError::CanonicalCodec(
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 3,
                min_bytes: MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
                max_bytes: MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
                actual_bytes: MIN_MLWE_PUBLIC_VECTOR_TB_BYTES - 1,
            }
        ))
    );
} // public_key_try_new_refuses_mismatched_non_initial_zero_non_canonical_and_out_of_bounds_inputs

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, XA-01@v2, BRANCH-PUBLIC-KEY-DECODE-FORM-MISMATCH@v2, BRANCH-PUBLIC-KEY-DECODE-EMPTY-ENCODING, BRANCH-PUBLIC-KEY-DECODE-UNSUPPORTED-VERSION, BRANCH-PUBLIC-KEY-DECODE-CODEC-REFUSAL@v2, BRANCH-PUBLIC-KEY-DECODE-HEADER-OR-IDENTITY-REFUSAL@v2, BRANCH-PUBLIC-KEY-DECODE-DOMAIN-INVARIANT-REFUSAL@v2
/// Contract: EnvelopePublicKeyProduct::decode_receipt refuses form-descriptor mismatches, empty 0-byte encodings, unsupported leading encoding-version bytes, empty/truncated/corrupt V1 ABI wire encodings, unknown or mismatched algebra wire codes, zero suite/anchor commitments or non-ML-DSA-87 pairwise anchors, and all-zero, non-canonical EIP-2537, >=3329 FIPS 203, or malformed P-384 payloads.
/// Arrange: valid BLS12-381 product decoded under BN254 accepted_form, empty 0-byte product, unsupported version 0 and 2 products, 1-byte [1_u8] V1 empty-ABI product, and V1-prefixed raw ABI-encoded frames under BLS12-381 and MlKem1024P384PairwiseEphemeral carrying unknown algebra code 0, mismatched algebra code 3, zero suite_id, non-ML-DSA-87 scheme code, zero pk1_g1, dirty EIP-2537 padding, >=3329 FIPS 203 ek coefficient, and zero-X P-384 SEC1 key.
/// Act: invoke decode_receipt on each malformed EnvelopePublicKeyProduct.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant.
#[test]
fn public_key_decode_receipt_refuses_form_version_codec_header_identity_and_domain_violations() {
    // Arrange
    let valid_bls = build_envelope_public_key_product(
        EnvelopePublicKeyProductConstructorParamsOverrides::default(),
    );
    let bls_form = EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient;
    let bls_schema = bls_form.schema().expect("schema");
    let pw_form = EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral;
    let pw_schema = pw_form.schema().expect("schema");

    let empty_wire = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: Vec::new(),
    };
    let bad_ver_zero = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: vec![0_u8],
    };
    let bad_ver_two = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: vec![2_u8, 0xAA],
    };
    let v1_empty_abi = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: vec![EnvelopeFormsEncodingVersion::V1.wire_code()],
    };
    let unknown_alg = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(
            &bls_schema,
            vec![
                FieldValue::Uint8(0),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE).to_vec()),
            ],
        ),
    };
    let wrong_alg = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(
            &bls_schema,
            vec![
                FieldValue::Uint8(EnvelopeAlgebraIdentifier::ElGamalBn254.wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE).to_vec()),
            ],
        ),
    };
    let zero_suite = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(
            &bls_schema,
            vec![
                FieldValue::Uint8(bls_form.envelope_algebra().wire_code()),
                FieldValue::Bytes64(ZERO_BYTES64),
                FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE).to_vec()),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE).to_vec()),
            ],
        ),
    };
    let bad_pq_scheme = EnvelopePublicKeyProduct {
        form_descriptor: pw_form,
        encoding: encode_versioned_raw_evm_frame(
            &pw_schema,
            vec![
                FieldValue::Uint8(pw_form.envelope_algebra().wire_code()),
                FieldValue::Uint16(SignatureSchemeId::Ed25519.wire_code()),
                FieldValue::Bytes64([0xAC_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(canonical_fips203_ek_bytes(
                    DEFAULT_FIPS203_COEFF,
                    DEFAULT_FIPS203_RHO_SEED_BYTE,
                )),
                FieldValue::Bytes(canonical_p384_sec1_uncompressed_bytes(
                    DEFAULT_P384_COORD_X_BYTE,
                    DEFAULT_P384_COORD_Y_BYTE,
                )),
            ],
        ),
    };
    let zero_pk1 = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(
            &bls_schema,
            vec![
                FieldValue::Uint8(bls_form.envelope_algebra().wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE).to_vec()),
            ],
        ),
    };
    let mut dirty_g1 = canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE).to_vec();
    dirty_g1[15] = 0x80;
    let dirty_pad = EnvelopePublicKeyProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(
            &bls_schema,
            vec![
                FieldValue::Uint8(bls_form.envelope_algebra().wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes(dirty_g1),
                FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE).to_vec()),
            ],
        ),
    };
    let mut bad_ek =
        canonical_fips203_ek_bytes(DEFAULT_FIPS203_COEFF, DEFAULT_FIPS203_RHO_SEED_BYTE);
    bad_ek[0..3].copy_from_slice(&pack_fips203_coeff_pair(4_095, DEFAULT_FIPS203_COEFF));
    let bad_fips = EnvelopePublicKeyProduct {
        form_descriptor: pw_form,
        encoding: encode_versioned_raw_evm_frame(
            &pw_schema,
            vec![
                FieldValue::Uint8(pw_form.envelope_algebra().wire_code()),
                FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                FieldValue::Bytes64([0xAC_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(bad_ek),
                FieldValue::Bytes(canonical_p384_sec1_uncompressed_bytes(
                    DEFAULT_P384_COORD_X_BYTE,
                    DEFAULT_P384_COORD_Y_BYTE,
                )),
            ],
        ),
    };
    let mut zero_x_p384 = canonical_p384_sec1_uncompressed_bytes(
        DEFAULT_P384_COORD_X_BYTE,
        DEFAULT_P384_COORD_Y_BYTE,
    );
    zero_x_p384[1..49].fill(0);
    let bad_p384 = EnvelopePublicKeyProduct {
        form_descriptor: pw_form,
        encoding: encode_versioned_raw_evm_frame(
            &pw_schema,
            vec![
                FieldValue::Uint8(pw_form.envelope_algebra().wire_code()),
                FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                FieldValue::Bytes64([0xAC_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(canonical_fips203_ek_bytes(
                    DEFAULT_FIPS203_COEFF,
                    DEFAULT_FIPS203_RHO_SEED_BYTE,
                )),
                FieldValue::Bytes(zero_x_p384),
            ],
        ),
    };

    // Act
    let r_form = valid_bls.decode_receipt(build_envelope_public_key_product_receipt_params(
        EnvelopePublicKeyProductReceiptParamsOverrides {
            accepted_form: Some(EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient),
        },
    ));
    let bls_receipt = build_envelope_public_key_product_receipt_params(
        EnvelopePublicKeyProductReceiptParamsOverrides {
            accepted_form: Some(bls_form),
        },
    );
    let pw_receipt = build_envelope_public_key_product_receipt_params(
        EnvelopePublicKeyProductReceiptParamsOverrides {
            accepted_form: Some(pw_form),
        },
    );
    let r_empty = empty_wire.decode_receipt(bls_receipt);
    let r_ver_zero = bad_ver_zero.decode_receipt(bls_receipt);
    let r_ver_two = bad_ver_two.decode_receipt(bls_receipt);
    let r_v1_empty = v1_empty_abi.decode_receipt(bls_receipt);
    let r_unk = unknown_alg.decode_receipt(bls_receipt);
    let r_alg = wrong_alg.decode_receipt(bls_receipt);
    let r_suite = zero_suite.decode_receipt(bls_receipt);
    let r_pq = bad_pq_scheme.decode_receipt(pw_receipt);
    let r_zero = zero_pk1.decode_receipt(bls_receipt);
    let r_pad = dirty_pad.decode_receipt(bls_receipt);
    let r_fips = bad_fips.decode_receipt(pw_receipt);
    let r_p384 = bad_p384.decode_receipt(pw_receipt);

    // Assert
    assert_eq!(
        r_form,
        Err(EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
            expected_form: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
            actual_form: bls_form,
        })
    );
    assert_eq!(r_empty, Err(EnvelopeFormsError::EmptyProductEncoding));
    assert_eq!(
        r_ver_zero,
        Err(EnvelopeFormsError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        r_ver_two,
        Err(EnvelopeFormsError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        r_v1_empty,
        Err(EnvelopeFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 160,
                actual_bytes: 0,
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
            KeyCommitmentError::NonMlDsa87PqAnchorScheme {
                actual_scheme: SignatureSchemeId::Ed25519,
            }
        ))
    );
    assert_eq!(r_zero, Err(EnvelopeFormsError::ZeroPublicKeyComponent));
    assert_eq!(
        r_pad,
        Err(EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        r_fips,
        Err(
            EnvelopeFormsError::NonCanonicalFips203EncapsulationKeyCoefficient {
                coefficient_index: 0,
                coefficient_value: 4_095,
            }
        )
    );
    assert_eq!(
        r_p384,
        Err(EnvelopeFormsError::InvalidP384UncompressedPublicKey {
            actual_bytes: ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
        })
    );
} // public_key_decode_receipt_refuses_form_version_codec_header_identity_and_domain_violations
