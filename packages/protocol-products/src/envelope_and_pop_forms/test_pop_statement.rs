//! Unit tests for [`PopStatementProduct`] encoding (`try_new`), `form_descriptor`, and receipt-decoder conformance (`decode_receipt`) across all seven recipient registration and `Q17g` pairwise device-binding forms (`CR-04@v2`, `IW-05@v2`, `LC-08@v2`, `S32@v2`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::PAIRING_SCALAR_BYTES;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use crate::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, KeyCommitmentError, ML_DSA_87_SIGNATURE_BYTES,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_pq_key_commitment,
};

use super::mock::{canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes};
use super::mock_malformed::{NON_ZERO_BYTES64, ZERO_BYTES64, encode_versioned_raw_evm_frame};
use super::mock_pop::{
    DEFAULT_EPHEMERAL_PK_DIGEST_BYTE, DEFAULT_PUBLIC_KEY_DIGEST_BYTE, DEFAULT_SCHNORR_R1_BYTE,
    DEFAULT_SCHNORR_R2_BYTE, DEFAULT_SCHNORR_S1_BYTE, DEFAULT_SCHNORR_S2_BYTE,
    DEFAULT_SESSION_DIGEST_BYTE,
};
use super::{
    EnvelopeAlgebraIdentifier, EnvelopeFormsDomain, EnvelopeFormsEncodingVersion,
    EnvelopeFormsError, MAX_MLWE_T1_POP_PROOF_BYTES, MIN_MLWE_T1_POP_PROOF_BYTES,
    MlweT1PopStatementViewOverrides, PairwiseDeviceBindingPopViewOverrides,
    PopStatementFormDescriptor, PopStatementProduct, PopStatementProductConstructorParamsOverrides,
    PopStatementProductReceiptParamsOverrides, PopStatementView,
    SchnorrBls12_381PopStatementViewOverrides, build_mlwe_t1_pop_statement_view,
    build_pairwise_device_binding_pop_view, build_pop_statement_product,
    build_pop_statement_product_constructor_params, build_pop_statement_product_receipt_params,
    build_schnorr_bls12_381_pop_statement_view,
};

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, XA-01@v2, BRANCH-POP-ENCODE-VALID@v2, BRANCH-POP-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: PopStatementProduct::try_new encodes all seven closed PopStatementFormDescriptor variants (including Category 5 and Category 3 Module-LWE and both EvmBytes20 and ProtocolBytes64 recipient principals) with V1 framing, exposes form_descriptor(), and round-trips identically through decode_receipt.
/// Arrange: valid PopStatementProductConstructorParams across all seven PopStatementFormDescriptor::ALL variants plus a ProtocolBytes64 MlweCat3T1ShortKeyPop variant.
/// Act: construct each PopStatementProduct via try_new, inspect form_descriptor(), and decode via decode_receipt().
/// Assert: every product preserves form_descriptor() and round-trips its exact arranged PopStatementView.
#[test]
fn pop_statement_product_encodes_and_round_trips_all_seven_forms_and_principal_widths() {
    // Arrange
    let params_list = PopStatementFormDescriptor::ALL.map(|form| {
        build_pop_statement_product_constructor_params(
            PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        )
    });
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
        )),
    });
    let proto_params = build_pop_statement_product_constructor_params(
        PopStatementProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PopStatementView::MlweCat3T1ShortKeyPop(
                build_mlwe_t1_pop_statement_view(MlweT1PopStatementViewOverrides {
                    recipient_principal: Some(proto_principal),
                    ..MlweT1PopStatementViewOverrides::default()
                }),
            )),
        },
    );

    // Act
    for params in params_list {
        let expected_form = params.form_descriptor;
        let expected_view = params.view.clone();
        let product = PopStatementProduct::try_new(params).expect("valid PoP encodes");
        let decoded = product
            .decode_receipt(build_pop_statement_product_receipt_params(
                PopStatementProductReceiptParamsOverrides {
                    accepted_form: Some(expected_form),
                },
            ))
            .expect("valid PoP decodes");

        // Assert
        assert_eq!(product.form_descriptor(), expected_form);
        assert_eq!(decoded, expected_view);
    }

    let expected_proto_view = proto_params.view.clone();
    let proto_pop = PopStatementProduct::try_new(proto_params).expect("64B principal PoP encodes");
    let decoded_proto = proto_pop
        .decode_receipt(build_pop_statement_product_receipt_params(
            PopStatementProductReceiptParamsOverrides {
                accepted_form: Some(PopStatementFormDescriptor::MlweCat3T1ShortKeyPop),
            },
        ))
        .expect("64B principal PoP decodes");
    assert_eq!(
        proto_pop.form_descriptor(),
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop
    );
    assert_eq!(decoded_proto, expected_proto_view);
} // pop_statement_product_encodes_and_round_trips_all_seven_forms_and_principal_widths

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, XA-01@v2, BRANCH-POP-ENCODE-FORM-MISMATCH@v2, BRANCH-POP-ENCODE-NON-INITIAL-PQ-ANCHOR, BRANCH-POP-ENCODE-ZERO-OR-SIGNATURE-WIDTH-REFUSAL@v2, BRANCH-POP-ENCODE-NON-CANONICAL-EIP2537-PADDING, BRANCH-POP-ENCODE-CODEC-REFUSAL@v2
/// Contract: PopStatementProduct::try_new refuses descriptor/view mismatches, rotated PQ anchors on pairwise forms, zero PoP digests/commitments/responses/signatures, wrong-width pairwise ML-DSA-87 signatures, dirty EIP-2537 top-16 padding, and out-of-bounds T1 proof byte lengths.
/// Arrange: mismatched constructor params, rotated-anchor pairwise params, zero public_key_digest params, zero pairwise signature params, 100-byte pairwise signature params, dirty EIP-2537 R_1 Schnorr params, and 1023-byte T1 proof params.
/// Act: invoke PopStatementProduct::try_new on each invalid input.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant.
#[test]
fn pop_statement_try_new_refuses_mismatched_non_initial_zero_width_padding_and_codec_violations() {
    // Arrange
    let mismatch = build_pop_statement_product_constructor_params(
        PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
            view: Some(
                build_pop_statement_product_constructor_params(
                    PopStatementProductConstructorParamsOverrides {
                        form_descriptor: Some(PopStatementFormDescriptor::MlweCat3T1ShortKeyPop),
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
    let non_initial = build_pop_statement_product_constructor_params(
        PopStatementProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PopStatementView::MlKem1024PairwiseDeviceBinding(
                build_pairwise_device_binding_pop_view(PairwiseDeviceBindingPopViewOverrides {
                    reader_pq_key_commitment: Some(rotated),
                    ..PairwiseDeviceBindingPopViewOverrides::default()
                }),
            )),
        },
    );
    let zero_digest = build_pop_statement_product_constructor_params(
        PopStatementProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PopStatementView::MlweCat5T1ShortKeyPop(
                build_mlwe_t1_pop_statement_view(MlweT1PopStatementViewOverrides {
                    public_key_digest: Some(ZERO_BYTES64),
                    ..MlweT1PopStatementViewOverrides::default()
                }),
            )),
        },
    );
    let zero_sig = build_pop_statement_product_constructor_params(
        PopStatementProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PopStatementView::MlKem1024PairwiseDeviceBinding(
                build_pairwise_device_binding_pop_view(PairwiseDeviceBindingPopViewOverrides {
                    reader_mldsa87_signature: Some(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                    ..PairwiseDeviceBindingPopViewOverrides::default()
                }),
            )),
        },
    );
    let bad_sig_width = build_pop_statement_product_constructor_params(
        PopStatementProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PopStatementView::MlKem1024P384PairwiseDeviceBinding(
                build_pairwise_device_binding_pop_view(PairwiseDeviceBindingPopViewOverrides {
                    reader_mldsa87_signature: Some(vec![0xA2_u8; 100]),
                    ..PairwiseDeviceBindingPopViewOverrides::default()
                }),
            )),
        },
    );
    let mut dirty_r1 = canonical_eip2537_g1_bytes(DEFAULT_SCHNORR_R1_BYTE);
    dirty_r1[0] = 0x01;
    let bad_pad = build_pop_statement_product_constructor_params(
        PopStatementProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PopStatementView::SchnorrBls12_381Pop(
                build_schnorr_bls12_381_pop_statement_view(
                    SchnorrBls12_381PopStatementViewOverrides {
                        commitment_r1_g1: Some(dirty_r1),
                        ..SchnorrBls12_381PopStatementViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let bad_t1_len = build_pop_statement_product_constructor_params(
        PopStatementProductConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(PopStatementView::MlweCat5T1ShortKeyPop(
                build_mlwe_t1_pop_statement_view(MlweT1PopStatementViewOverrides {
                    t1_pop_proof_bytes: Some(vec![0x3A_u8; MIN_MLWE_T1_POP_PROOF_BYTES - 1]),
                    ..MlweT1PopStatementViewOverrides::default()
                }),
            )),
        },
    );

    // Act
    let r_mismatch = PopStatementProduct::try_new(mismatch);
    let r_non_init = PopStatementProduct::try_new(non_initial);
    let r_zero_dig = PopStatementProduct::try_new(zero_digest);
    let r_zero_sig = PopStatementProduct::try_new(zero_sig);
    let r_sig_len = PopStatementProduct::try_new(bad_sig_width);
    let r_pad = PopStatementProduct::try_new(bad_pad);
    let r_codec = PopStatementProduct::try_new(bad_t1_len);

    // Assert
    assert_eq!(
        r_mismatch,
        Err(EnvelopeFormsError::PopStatementFormMismatch {
            expected_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            actual_form: PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
        })
    );
    assert_eq!(
        r_non_init,
        Err(EnvelopeFormsError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        r_zero_dig,
        Err(EnvelopeFormsError::ZeroPopStatementComponent)
    );
    assert_eq!(
        r_zero_sig,
        Err(EnvelopeFormsError::ZeroPopStatementComponent)
    );
    assert_eq!(
        r_sig_len,
        Err(
            EnvelopeFormsError::InvalidPairwisePopMlDsa87SignatureLength {
                expected_bytes: ML_DSA_87_SIGNATURE_BYTES,
                actual_bytes: 100,
            }
        )
    );
    assert_eq!(
        r_pad,
        Err(EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        r_codec,
        Err(EnvelopeFormsError::CanonicalCodec(
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 8,
                min_bytes: MIN_MLWE_T1_POP_PROOF_BYTES,
                max_bytes: MAX_MLWE_T1_POP_PROOF_BYTES,
                actual_bytes: MIN_MLWE_T1_POP_PROOF_BYTES - 1,
            }
        ))
    );
} // pop_statement_try_new_refuses_mismatched_non_initial_zero_width_padding_and_codec_violations

/// Covers: CR-04@v2, IW-05@v2, LC-08@v2, S32@v2, XA-01@v2, BRANCH-POP-DECODE-FORM-MISMATCH@v2, BRANCH-POP-DECODE-EMPTY-ENCODING, BRANCH-POP-DECODE-UNSUPPORTED-VERSION, BRANCH-POP-DECODE-CODEC-REFUSAL@v2, BRANCH-POP-DECODE-HEADER-OR-COMMITMENT-REFUSAL@v2, BRANCH-POP-DECODE-ZERO-OR-PADDING-REFUSAL@v2
/// Contract: PopStatementProduct::decode_receipt refuses descriptor mismatches, empty 0-byte encodings, unsupported leading encoding-version bytes, empty/corrupt V1 ABI wire encodings, unknown or mismatched algebra codes, interior 21..=63-byte principal slices, zero suite/principal/signer commitments, all-zero PoP digests/proofs, and dirty EIP-2537 Schnorr point padding.
/// Arrange: built SchnorrBls12_381Pop product decoded under SchnorrBn254Pop, empty 0-byte product, unsupported version-9 product, 1-byte [1_u8] V1 empty-ABI product, and V1-prefixed raw ABI frames under SchnorrBls12_381Pop and MlKem1024PairwiseDeviceBinding carrying unknown algebra code 0, mismatched algebra code 3, 32-byte interior principal slice under EvmBytes20, zero suite_id, disallowed Secp256k1 scheme under PostQuantumOrHybridHandshake, zero response_s2, dirty EIP-2537 R_2 padding, and zero pairwise ML-DSA-87 signature.
/// Act: invoke decode_receipt on each malformed PopStatementProduct.
/// Assert: each call fails with its exact whole expected EnvelopeFormsError variant.
#[test]
fn pop_statement_decode_receipt_refuses_form_version_codec_header_principal_width_and_payload_violations()
 {
    // Arrange
    let bls_form = PopStatementFormDescriptor::SchnorrBls12_381Pop;
    let bls_schema = bls_form.schema().expect("schema");
    let valid_bls =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides::default());

    let base_fields = vec![
        FieldValue::Uint8(bls_form.envelope_algebra().wire_code()),
        FieldValue::Bytes64(NON_ZERO_BYTES64),
        FieldValue::Uint8(PrincipalIdFormDescriptor::EvmBytes20.wire_code()),
        FieldValue::Bytes(vec![0x44_u8; EVM_PRINCIPAL_ID_BYTES]),
        FieldValue::Uint8(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake.wire_code(),
        ),
        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
        FieldValue::Bytes64(NON_ZERO_BYTES64),
        FieldValue::Bytes64([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_SCHNORR_R1_BYTE).to_vec()),
        FieldValue::Bytes32([DEFAULT_SCHNORR_S1_BYTE; PAIRING_SCALAR_BYTES]),
        FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_SCHNORR_R2_BYTE).to_vec()),
        FieldValue::Bytes32([DEFAULT_SCHNORR_S2_BYTE; PAIRING_SCALAR_BYTES]),
    ];

    let empty_wire = PopStatementProduct {
        form_descriptor: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
        encoding: Vec::new(),
    };
    let bad_ver = PopStatementProduct {
        form_descriptor: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
        encoding: vec![9_u8],
    };
    let v1_empty_abi = PopStatementProduct {
        form_descriptor: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
        encoding: vec![EnvelopeFormsEncodingVersion::V1.wire_code()],
    };
    let mut f_unk = base_fields.clone();
    f_unk[0] = FieldValue::Uint8(0);
    let mut f_alg = base_fields.clone();
    f_alg[0] = FieldValue::Uint8(EnvelopeAlgebraIdentifier::ElGamalBn254.wire_code());
    let mut f_prin_32 = base_fields.clone();
    f_prin_32[3] = FieldValue::Bytes(vec![0x44_u8; 32]);
    let mut f_zero_suite = base_fields.clone();
    f_zero_suite[1] = FieldValue::Bytes64(ZERO_BYTES64);
    let mut f_bad_signer = base_fields.clone();
    f_bad_signer[5] = FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code());
    let mut f_zero_s2 = base_fields.clone();
    f_zero_s2[11] = FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]);
    let mut dirty_r2 = canonical_eip2537_g2_bytes(DEFAULT_SCHNORR_R2_BYTE).to_vec();
    dirty_r2[64] = 0x01;
    let mut f_dirty_pad = base_fields;
    f_dirty_pad[10] = FieldValue::Bytes(dirty_r2);

    let pw_zero_sig = PopStatementProduct {
        form_descriptor: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
        encoding: encode_versioned_raw_evm_frame(
            &PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
                .schema()
                .expect("pw schema"),
            vec![
                FieldValue::Uint8(EnvelopeAlgebraIdentifier::MlKem1024Pairwise.wire_code()),
                FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                FieldValue::Bytes64(NON_ZERO_BYTES64),
                FieldValue::Bytes64([DEFAULT_EPHEMERAL_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes64([DEFAULT_SESSION_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
            ],
        ),
    };

    let bls_receipt =
        build_pop_statement_product_receipt_params(PopStatementProductReceiptParamsOverrides {
            accepted_form: Some(bls_form),
        });
    let pw_receipt =
        build_pop_statement_product_receipt_params(PopStatementProductReceiptParamsOverrides {
            accepted_form: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
        });

    // Act
    let r_form = valid_bls.decode_receipt(build_pop_statement_product_receipt_params(
        PopStatementProductReceiptParamsOverrides {
            accepted_form: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
        },
    ));
    let r_empty = empty_wire.decode_receipt(pw_receipt);
    let r_ver = bad_ver.decode_receipt(pw_receipt);
    let r_v1_empty = v1_empty_abi.decode_receipt(pw_receipt);
    let r_unk = (PopStatementProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(&bls_schema, f_unk),
    })
    .decode_receipt(bls_receipt);
    let r_alg = (PopStatementProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(&bls_schema, f_alg),
    })
    .decode_receipt(bls_receipt);
    let r_prin = (PopStatementProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(&bls_schema, f_prin_32),
    })
    .decode_receipt(bls_receipt);
    let r_suite = (PopStatementProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(&bls_schema, f_zero_suite),
    })
    .decode_receipt(bls_receipt);
    let r_signer = (PopStatementProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(&bls_schema, f_bad_signer),
    })
    .decode_receipt(bls_receipt);
    let r_zero_s2 = (PopStatementProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(&bls_schema, f_zero_s2),
    })
    .decode_receipt(bls_receipt);
    let r_pad = (PopStatementProduct {
        form_descriptor: bls_form,
        encoding: encode_versioned_raw_evm_frame(&bls_schema, f_dirty_pad),
    })
    .decode_receipt(bls_receipt);
    let r_pw_zero = pw_zero_sig.decode_receipt(pw_receipt);

    // Assert
    assert_eq!(
        r_form,
        Err(EnvelopeFormsError::PopStatementFormMismatch {
            expected_form: PopStatementFormDescriptor::SchnorrBn254Pop,
            actual_form: bls_form,
        })
    );
    assert_eq!(r_empty, Err(EnvelopeFormsError::EmptyProductEncoding));
    assert_eq!(
        r_ver,
        Err(EnvelopeFormsError::UnsupportedEncodingVersion { wire_code: 9 })
    );
    assert_eq!(
        r_v1_empty,
        Err(EnvelopeFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 288,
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
        r_prin,
        Err(EnvelopeFormsError::InvalidPrincipalByteWidth {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            actual_bytes: 32,
        })
    );
    assert_eq!(
        r_suite,
        Err(EnvelopeFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroCompatibilitySuiteId
        ))
    );
    assert_eq!(
        r_signer,
        Err(EnvelopeFormsError::KeyCommitment(
            KeyCommitmentError::SignatureSchemeDisallowedForHandshakeForm {
                form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                scheme_id: SignatureSchemeId::Secp256k1,
            }
        ))
    );
    assert_eq!(
        r_zero_s2,
        Err(EnvelopeFormsError::ZeroPopStatementComponent)
    );
    assert_eq!(
        r_pad,
        Err(EnvelopeFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        r_pw_zero,
        Err(EnvelopeFormsError::ZeroPopStatementComponent)
    );
} // pop_statement_decode_receipt_refuses_form_version_codec_header_principal_width_and_payload_violations
