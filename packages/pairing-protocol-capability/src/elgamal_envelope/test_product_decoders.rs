//! Unit tests for `decode_public_key_product`, `decode_secret_key_product`, and `decode_pop_proof_product`.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    BN254_SCALAR_MODULUS_BE, GroupConstantParams, GroupConstantPayload, IPairingCapability,
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier, SCALAR_CANONICAL_BYTES,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDPublicKeyViewOverrides, AlternativeDSecretKeyViewOverrides,
    ElGamalBn254PublicKeyViewOverrides, ElGamalRecipientSecretKeyViewOverrides,
    EnvelopeAlgebraIdentifier, EnvelopeFormsError, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyView,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyView, PopStatementFormDescriptor,
    PopStatementProductConstructorParamsOverrides, PopStatementView,
    SchnorrBn254PopStatementViewOverrides, build_alternative_d_public_key_view,
    build_alternative_d_secret_key_view, build_elgamal_bn254_public_key_view,
    build_elgamal_recipient_secret_key_view, build_envelope_public_key_product,
    build_envelope_secret_key_product, build_pop_statement_product,
    build_schnorr_bn254_pop_statement_view,
};

use super::test_field_math::cofactor_coset_evm_point_bytes;
use super::test_support_hasher::SyntheticScalarHashBackend;
use super::test_support_models::SyntheticPairingBackend;
use super::{
    DecodePopProofProductParamsOverrides, DecodePopProofProductPayloadOverrides,
    DecodePublicKeyProductParamsOverrides, DecodePublicKeyProductPayloadOverrides,
    DecodeSecretKeyProductParamsOverrides, DecodeSecretKeyProductPayloadOverrides,
    ElGamalEnvelopeCapabilityConstructorParamsOverrides, ElGamalEnvelopeError,
    ElGamalPublicKeyMaterialOverrides, ElGamalSecretKeyMaterialOverrides, ElGamalSecretSlot,
    IElGamalEnvelopeCapability, SchnorrPopProofMaterialOverrides,
    build_decode_pop_proof_product_params, build_decode_pop_proof_product_payload,
    build_decode_public_key_product_params, build_decode_public_key_product_payload,
    build_decode_secret_key_product_params, build_decode_secret_key_product_payload,
    build_elgamal_envelope_capability, build_elgamal_public_key_material,
    build_elgamal_secret_key_material, build_schnorr_pop_proof_material,
};

/// Covers: CR-04, LC-08, BRANCH-PUBLIC-KEY-DECODE-ALGEBRA-REFUSAL, BRANCH-PUBLIC-KEY-DECODE-RECEIPT-REFUSAL, BRANCH-PUBLIC-KEY-DECODE-CURVE-OR-SUBGROUP-REFUSAL, BRANCH-PUBLIC-KEY-DECODE-VALID, BRANCH-SECRET-KEY-DECODE-ALGEBRA-REFUSAL, BRANCH-SECRET-KEY-DECODE-RECEIPT-REFUSAL, BRANCH-SECRET-KEY-DECODE-SCALAR-OR-DUPLICATE-REFUSAL, BRANCH-SECRET-KEY-DECODE-PUBLIC-KEY-MISMATCH, BRANCH-SECRET-KEY-DECODE-VALID, BRANCH-POP-PROOF-DECODE-ALGEBRA-REFUSAL, BRANCH-POP-PROOF-DECODE-RECEIPT-REFUSAL, BRANCH-POP-PROOF-DECODE-POINT-OR-SCALAR-REFUSAL, BRANCH-POP-PROOF-DECODE-VALID
/// Contract: decode_public_key_product, decode_secret_key_product, and decode_pop_proof_product enforce algebra/curve compatibility, product receipt checks, prime-subgroup and non-identity/non-zero bounds, x != y secret uniqueness, and G1/G2 public-key agreement across classical and Alternative D dual products.
/// Arrange: BN254 and BLS12-381 capabilities, valid curve-backed public-key, secret-key, and PoP products (including AlternativeDDualRecipient), and malformed form-mismatched, cofactor-coset, unreduced-scalar, and keypair-mismatched products.
/// Act: decode valid and invalid public-key, secret-key, and PoP products across BN254 and BLS12-381.
/// Assert: refusals return exact algebra, EnvelopeForms, PairingCapability, Identity*Element, ZeroSchnorrPopResponse, and SecretKeyPublicKeyMismatch errors, and valid products round-trip exact algebraic material.
#[test]
fn key_and_pop_product_decoders_enforce_receipt_subgroup_and_keypair_hygiene() {
    // Arrange
    let bn_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_cap = build_elgamal_envelope_capability(
        bn_pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let bls_cap = build_elgamal_envelope_capability(
        bls_pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );

    let bn_pk_mat = build_elgamal_public_key_material(
        &bn_pairing,
        ElGamalPublicKeyMaterialOverrides::default(),
    );
    let bn_sk_mat = build_elgamal_secret_key_material(
        &bn_pairing,
        ElGamalSecretKeyMaterialOverrides::default(),
    );
    let bn_pop_mat =
        build_schnorr_pop_proof_material(&bn_pairing, SchnorrPopProofMaterialOverrides::default());
    let bn_pk_prod =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient),
            view: Some(EnvelopePublicKeyView::ElGamalBn254Recipient(
                build_elgamal_bn254_public_key_view(ElGamalBn254PublicKeyViewOverrides {
                    suite_id: None,
                    pk1_g1: Some(
                        <[u8; 64]>::try_from(bn_pk_mat.pk1_g1_evm_bytes.as_slice())
                            .expect("64-byte BN254 G1"),
                    ),
                    pk2_g2: Some(
                        <[u8; 128]>::try_from(bn_pk_mat.pk2_g2_evm_bytes.as_slice())
                            .expect("128-byte BN254 G2"),
                    ),
                }),
            )),
        });
    let bn_sk_prod =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient),
            view: Some(EnvelopeSecretKeyView::ElGamalBn254Recipient(
                build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                    suite_id: None,
                    scalar_x: Some(bn_sk_mat.scalar_x_secret.clone()),
                    scalar_y: Some(bn_sk_mat.scalar_y_secret.clone()),
                }),
            )),
        });
    let bn_pop_prod = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
        view: Some(PopStatementView::SchnorrBn254Pop(
            build_schnorr_bn254_pop_statement_view(SchnorrBn254PopStatementViewOverrides {
                public_key_digest: Some(bn_pop_mat.public_key_digest),
                commitment_r1_g1: Some(
                    <[u8; 64]>::try_from(bn_pop_mat.commitment_r1_g1_evm_bytes.as_slice())
                        .expect("64-byte BN254 R1"),
                ),
                response_s1: Some(bn_pop_mat.response_s1_be_bytes),
                commitment_r2_g2: Some(
                    <[u8; 128]>::try_from(bn_pop_mat.commitment_r2_g2_evm_bytes.as_slice())
                        .expect("128-byte BN254 R2"),
                ),
                response_s2: Some(bn_pop_mat.response_s2_be_bytes),
                ..SchnorrBn254PopStatementViewOverrides::default()
            }),
        )),
    });

    let bls_pk_mat = build_elgamal_public_key_material(
        &bls_pairing,
        ElGamalPublicKeyMaterialOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
            ..ElGamalPublicKeyMaterialOverrides::default()
        },
    );
    let bls_sk_mat = build_elgamal_secret_key_material(
        &bls_pairing,
        ElGamalSecretKeyMaterialOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
            ..ElGamalSecretKeyMaterialOverrides::default()
        },
    );
    let dual_pk_prod =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient),
            view: Some(EnvelopePublicKeyView::AlternativeDDualRecipient(
                build_alternative_d_public_key_view(AlternativeDPublicKeyViewOverrides {
                    pk1_g1: Some(
                        <[u8; 128]>::try_from(bls_pk_mat.pk1_g1_evm_bytes.as_slice())
                            .expect("128-byte BLS12-381 G1"),
                    ),
                    pk2_g2: Some(
                        <[u8; 256]>::try_from(bls_pk_mat.pk2_g2_evm_bytes.as_slice())
                            .expect("256-byte BLS12-381 G2"),
                    ),
                    ..AlternativeDPublicKeyViewOverrides::default()
                }),
            )),
        });
    let dual_sk_prod =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient),
            view: Some(EnvelopeSecretKeyView::AlternativeDDualRecipient(
                build_alternative_d_secret_key_view(AlternativeDSecretKeyViewOverrides {
                    scalar_x: Some(bls_sk_mat.scalar_x_secret.clone()),
                    scalar_y: Some(bls_sk_mat.scalar_y_secret.clone()),
                    ..AlternativeDSecretKeyViewOverrides::default()
                }),
            )),
        });

    let coset_g2 = <[u8; 128]>::try_from(
        cofactor_coset_evm_point_bytes(PairingCurveIdentifier::Bn254, PairingGroupIdentifier::G2)
            .as_slice(),
    )
    .expect("128-byte BN254 G2 coset");
    let coset_pk_prod =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient),
            view: Some(EnvelopePublicKeyView::ElGamalBn254Recipient(
                build_elgamal_bn254_public_key_view(ElGamalBn254PublicKeyViewOverrides {
                    suite_id: None,
                    pk1_g1: Some(
                        <[u8; 64]>::try_from(bn_pk_mat.pk1_g1_evm_bytes.as_slice())
                            .expect("64-byte BN254 G1"),
                    ),
                    pk2_g2: Some(coset_g2),
                }),
            )),
        });

    let unreduced_sk_prod =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient),
            view: Some(EnvelopeSecretKeyView::AlternativeDDualRecipient(
                build_alternative_d_secret_key_view(AlternativeDSecretKeyViewOverrides {
                    scalar_x: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
                            ),
                            secret_bytes: Some(vec![0xFF_u8; SCALAR_CANONICAL_BYTES]),
                        },
                    )),
                    ..AlternativeDSecretKeyViewOverrides::default()
                }),
            )),
        });

    let other_pk_mat = build_elgamal_public_key_material(
        &bn_pairing,
        ElGamalPublicKeyMaterialOverrides {
            pk1_g1: Some(bn_pk_mat.pk1_g1.clone()),
            pk2_g2: Some(bn_pairing.g2_generator(GroupConstantParams, GroupConstantPayload)),
            ..ElGamalPublicKeyMaterialOverrides::default()
        },
    );

    let unreduced_pop_prod =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
            view: Some(PopStatementView::SchnorrBn254Pop(
                build_schnorr_bn254_pop_statement_view(SchnorrBn254PopStatementViewOverrides {
                    commitment_r1_g1: Some(
                        <[u8; 64]>::try_from(bn_pop_mat.commitment_r1_g1_evm_bytes.as_slice())
                            .expect("64-byte R1"),
                    ),
                    commitment_r2_g2: Some(
                        <[u8; 128]>::try_from(bn_pop_mat.commitment_r2_g2_evm_bytes.as_slice())
                            .expect("128-byte R2"),
                    ),
                    response_s1: Some(BN254_SCALAR_MODULUS_BE),
                    ..SchnorrBn254PopStatementViewOverrides::default()
                }),
            )),
        });

    // Act
    let pk_alg_err = bn_cap.decode_public_key_product(
        build_decode_public_key_product_params(DecodePublicKeyProductParamsOverrides {
            expected_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        }),
        build_decode_public_key_product_payload(
            &bn_pk_prod,
            DecodePublicKeyProductPayloadOverrides,
        ),
    );
    let pk_receipt_err = bls_cap.decode_public_key_product(
        build_decode_public_key_product_params(DecodePublicKeyProductParamsOverrides {
            expected_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBls12_381),
        }),
        build_decode_public_key_product_payload(
            &dual_pk_prod,
            DecodePublicKeyProductPayloadOverrides,
        ),
    );
    let pk_subgroup_err = bn_cap.decode_public_key_product(
        build_decode_public_key_product_params(DecodePublicKeyProductParamsOverrides::default()),
        build_decode_public_key_product_payload(
            &coset_pk_prod,
            DecodePublicKeyProductPayloadOverrides,
        ),
    );
    let pk_valid =
        bn_cap
            .decode_public_key_product(
                build_decode_public_key_product_params(
                    DecodePublicKeyProductParamsOverrides::default(),
                ),
                build_decode_public_key_product_payload(
                    &bn_pk_prod,
                    DecodePublicKeyProductPayloadOverrides,
                ),
            )
            .expect("valid BN254 public key decodes");
    let dual_pk_valid = bls_cap
        .decode_public_key_product(
            build_decode_public_key_product_params(DecodePublicKeyProductParamsOverrides {
                expected_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
            }),
            build_decode_public_key_product_payload(
                &dual_pk_prod,
                DecodePublicKeyProductPayloadOverrides,
            ),
        )
        .expect("valid Alternative D dual public key pairing half decodes");

    let sk_alg_err = bn_cap.decode_secret_key_product(
        build_decode_secret_key_product_params(DecodeSecretKeyProductParamsOverrides {
            expected_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBls12_381),
        }),
        build_decode_secret_key_product_payload(
            &bn_sk_prod,
            DecodeSecretKeyProductPayloadOverrides::default(),
        ),
    );
    let sk_receipt_err = bls_cap.decode_secret_key_product(
        build_decode_secret_key_product_params(DecodeSecretKeyProductParamsOverrides {
            expected_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBls12_381),
        }),
        build_decode_secret_key_product_payload(
            &dual_sk_prod,
            DecodeSecretKeyProductPayloadOverrides::default(),
        ),
    );
    let sk_scalar_err = bls_cap.decode_secret_key_product(
        build_decode_secret_key_product_params(DecodeSecretKeyProductParamsOverrides {
            expected_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
        }),
        build_decode_secret_key_product_payload(
            &unreduced_sk_prod,
            DecodeSecretKeyProductPayloadOverrides::default(),
        ),
    );
    let sk_pk_mismatch_err = bn_cap.decode_secret_key_product(
        build_decode_secret_key_product_params(DecodeSecretKeyProductParamsOverrides::default()),
        build_decode_secret_key_product_payload(
            &bn_sk_prod,
            DecodeSecretKeyProductPayloadOverrides {
                expected_public_key: Some(Some(&other_pk_mat)),
            },
        ),
    );
    let sk_valid =
        bn_cap
            .decode_secret_key_product(
                build_decode_secret_key_product_params(
                    DecodeSecretKeyProductParamsOverrides::default(),
                ),
                build_decode_secret_key_product_payload(
                    &bn_sk_prod,
                    DecodeSecretKeyProductPayloadOverrides {
                        expected_public_key: Some(Some(&bn_pk_mat)),
                    },
                ),
            )
            .expect("valid BN254 secret key matching public key decodes");

    let pop_alg_err = bn_cap.decode_pop_proof_product(
        build_decode_pop_proof_product_params(DecodePopProofProductParamsOverrides {
            expected_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise),
        }),
        build_decode_pop_proof_product_payload(&bn_pop_prod, DecodePopProofProductPayloadOverrides),
    );
    let pop_receipt_err = bls_cap.decode_pop_proof_product(
        build_decode_pop_proof_product_params(DecodePopProofProductParamsOverrides {
            expected_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBls12_381),
        }),
        build_decode_pop_proof_product_payload(&bn_pop_prod, DecodePopProofProductPayloadOverrides),
    );
    let pop_scalar_err = bn_cap.decode_pop_proof_product(
        build_decode_pop_proof_product_params(DecodePopProofProductParamsOverrides::default()),
        build_decode_pop_proof_product_payload(
            &unreduced_pop_prod,
            DecodePopProofProductPayloadOverrides,
        ),
    );
    let pop_valid = bn_cap
        .decode_pop_proof_product(
            build_decode_pop_proof_product_params(DecodePopProofProductParamsOverrides::default()),
            build_decode_pop_proof_product_payload(
                &bn_pop_prod,
                DecodePopProofProductPayloadOverrides,
            ),
        )
        .expect("valid BN254 PoP statement decodes");

    // Assert
    assert_eq!(
        pk_alg_err,
        Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        })
    );
    assert_eq!(
        pk_receipt_err,
        Err(ElGamalEnvelopeError::EnvelopeForms(
            EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
                expected_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
            }
        ))
    );
    assert_eq!(
        pk_subgroup_err,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G2,
            }
        ))
    );
    assert_eq!(pk_valid, bn_pk_mat);
    assert_eq!(dual_pk_valid, bls_pk_mat);

    assert_eq!(
        sk_alg_err,
        Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        })
    );
    assert_eq!(
        sk_receipt_err,
        Err(ElGamalEnvelopeError::EnvelopeForms(
            EnvelopeFormsError::EnvelopeSecretKeyFormMismatch {
                expected_form: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                actual_form: EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
            }
        ))
    );
    assert_eq!(
        sk_scalar_err,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bls12_381,
            }
        ))
    );
    assert_eq!(
        sk_pk_mismatch_err,
        Err(ElGamalEnvelopeError::SecretKeyPublicKeyMismatch {
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(sk_valid, bn_sk_mat);

    assert_eq!(
        pop_alg_err,
        Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
        })
    );
    assert_eq!(
        pop_receipt_err,
        Err(ElGamalEnvelopeError::EnvelopeForms(
            EnvelopeFormsError::PopStatementFormMismatch {
                expected_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
                actual_form: PopStatementFormDescriptor::SchnorrBn254Pop,
            }
        ))
    );
    assert_eq!(
        pop_scalar_err,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bn254,
            }
        ))
    );
    assert_eq!(pop_valid.commitment_r1_g1, bn_pop_mat.commitment_r1_g1);
    assert_eq!(pop_valid.response_s2, bn_pop_mat.response_s2);
} // key_and_pop_product_decoders_enforce_receipt_subgroup_and_keypair_hygiene
