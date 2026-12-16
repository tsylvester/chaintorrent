//! Unit tests for `prove_schnorr_pop`, `verify_schnorr_pop` (`BLS12-381` `BothSourceGroupsMsm` direct `G2` MSM and `BN254` `G1ArithmeticOnly` `EIP-197` 3-pair pairing product), and `verify_pop_products`.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    GroupConstantParams, GroupConstantPayload, IPairingCapability, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier, PairingScalarBuilderOverrides,
    PairingVerifierFormIdentifier, ScalarConstantParams, ScalarConstantPayload,
    build_pairing_scalar,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, TestRunner};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381PublicKeyViewOverrides, EnvelopeAlgebraIdentifier, EnvelopeFormsError,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView, PopStatementFormDescriptor,
    PopStatementProductConstructorParamsOverrides, PopStatementView,
    SchnorrBls12_381PopStatementViewOverrides, arb_envelope_public_key_product_for_form,
    build_elgamal_bls12_381_public_key_view, build_envelope_public_key_product,
    build_pop_statement_product, build_schnorr_bls12_381_pop_statement_view,
};

use super::test_support_hasher::SyntheticScalarHashBackend;
use super::test_support_models::SyntheticPairingBackend;
use super::{
    BYTES64_DIGEST_LENGTH, ElGamalDerivedKeypairOverrides,
    ElGamalEnvelopeCapabilityConstructorParamsOverrides, ElGamalEnvelopeError,
    ElGamalPopContextConstructorParamsOverrides, ElGamalPublicKeyMaterialOverrides,
    ElGamalSecretKeyMaterialOverrides, ElGamalSecretSlot, IElGamalEnvelopeCapability,
    ProveSchnorrPopParamsOverrides, ProveSchnorrPopPayloadOverrides, SecretScalarMaterialInput,
    VerifyPopProductsParamsOverrides, VerifyPopProductsPayloadOverrides,
    build_elgamal_derived_keypair, build_elgamal_envelope_capability, build_elgamal_pop_context,
    build_elgamal_public_key_material, build_elgamal_secret_key_material,
    build_prove_schnorr_pop_params, build_prove_schnorr_pop_payload,
    build_verify_pop_products_params, build_verify_pop_products_payload,
};

/// Covers: CR-04, LC-08, BRANCH-POP-PROVE-ALGEBRA-OR-KEY-HYGIENE-REFUSAL
/// Contract: prove_schnorr_pop refuses non-pairing/cross-curve algebras, curve or algebra disagreements across public_key/secret_key/pop_context, identity public keys, zero or duplicate secret scalars, inconsistent cached encodings, and G1/G2 keypair mismatches ahead of nonce evaluation.
/// Arrange: BLS12-381 ElGamalEnvelopeCapability, valid derived keypair, valid PoP context, and targeted mutations across algebra, curve, identity pk, zero/equal secret scalars, tampered cached bytes, and mismatched G1/G2 public keys.
/// Act: invoke prove_schnorr_pop on each invalid key/context configuration.
/// Assert: each call returns its exact typed ElGamalEnvelopeError refusal variant.
#[test]
fn prove_schnorr_pop_refuses_algebra_and_key_hygiene_violations() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let cap = build_elgamal_envelope_capability(
        pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let alg = EnvelopeAlgebraIdentifier::ElGamalBls12_381;
    let kp = build_elgamal_derived_keypair(&pairing, ElGamalDerivedKeypairOverrides::default());
    let ctx = build_elgamal_pop_context(ElGamalPopContextConstructorParamsOverrides {
        envelope_algebra: Some(alg),
        ..ElGamalPopContextConstructorParamsOverrides::default()
    });
    let k1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::PopNonceK1.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([13_u8]).collect()),
    });
    let k2 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::PopNonceK2.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([17_u8]).collect()),
    });

    let wrong_curve_pk = build_elgamal_public_key_material(
        &pairing,
        ElGamalPublicKeyMaterialOverrides {
            curve: Some(PairingCurveIdentifier::Bn254),
            envelope_algebra: Some(alg),
            ..ElGamalPublicKeyMaterialOverrides::default()
        },
    );
    let wrong_alg_ctx = build_elgamal_pop_context(ElGamalPopContextConstructorParamsOverrides {
        envelope_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
        ..ElGamalPopContextConstructorParamsOverrides::default()
    });
    let id_g1 = pairing.g1_identity(GroupConstantParams, GroupConstantPayload);
    let id_pk = build_elgamal_public_key_material(
        &pairing,
        ElGamalPublicKeyMaterialOverrides {
            pk1_g1: Some(id_g1),
            ..ElGamalPublicKeyMaterialOverrides::default()
        },
    );
    let zero_scalar = pairing.scalar_zero(ScalarConstantParams, ScalarConstantPayload);
    let zero_sk = build_elgamal_secret_key_material(
        &pairing,
        ElGamalSecretKeyMaterialOverrides {
            scalar_x: Some(zero_scalar),
            ..ElGamalSecretKeyMaterialOverrides::default()
        },
    );
    let dup_val = build_pairing_scalar(&pairing, PairingScalarBuilderOverrides { seed: Some(19) });
    let dup_sk = build_elgamal_secret_key_material(
        &pairing,
        ElGamalSecretKeyMaterialOverrides {
            scalar_x: Some(dup_val.clone()),
            scalar_y: Some(dup_val),
            ..ElGamalSecretKeyMaterialOverrides::default()
        },
    );
    let tampered_pk = build_elgamal_public_key_material(
        &pairing,
        ElGamalPublicKeyMaterialOverrides {
            pk1_g1_evm_bytes: Some(vec![0xFF_u8; 128]),
            ..ElGamalPublicKeyMaterialOverrides::default()
        },
    );
    let mismatched_g2_pk = build_elgamal_public_key_material(
        &pairing,
        ElGamalPublicKeyMaterialOverrides {
            pk1_g1: Some(kp.public_key.pk1_g1.clone()),
            pk2_g2: Some(pairing.g2_generator(GroupConstantParams, GroupConstantPayload)),
            ..ElGamalPublicKeyMaterialOverrides::default()
        },
    );

    // Act
    let r_non_pairing = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        }),
        build_prove_schnorr_pop_payload(
            &kp.public_key,
            &kp.secret_key,
            &ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_cross_curve = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBn254),
        }),
        build_prove_schnorr_pop_payload(
            &kp.public_key,
            &kp.secret_key,
            &ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_curve_disagree = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(alg),
        }),
        build_prove_schnorr_pop_payload(
            &wrong_curve_pk,
            &kp.secret_key,
            &ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_alg_disagree = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(alg),
        }),
        build_prove_schnorr_pop_payload(
            &kp.public_key,
            &kp.secret_key,
            &wrong_alg_ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_id_pk = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(alg),
        }),
        build_prove_schnorr_pop_payload(
            &id_pk,
            &kp.secret_key,
            &ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_zero_sk = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(alg),
        }),
        build_prove_schnorr_pop_payload(
            &kp.public_key,
            &zero_sk,
            &ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_dup_sk = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(alg),
        }),
        build_prove_schnorr_pop_payload(
            &kp.public_key,
            &dup_sk,
            &ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_tampered = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(alg),
        }),
        build_prove_schnorr_pop_payload(
            &tampered_pk,
            &kp.secret_key,
            &ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_mismatch_g2 = cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
            envelope_algebra: Some(alg),
        }),
        build_prove_schnorr_pop_payload(
            &mismatched_g2_pk,
            &kp.secret_key,
            &ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1),
            SecretScalarMaterialInput::CanonicalSecret(&k2),
            ProveSchnorrPopPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        r_non_pairing,
        Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        })
    );
    assert_eq!(
        r_cross_curve,
        Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve {
            curve: PairingCurveIdentifier::Bls12_381,
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
        })
    );
    assert_eq!(
        r_curve_disagree,
        Err(ElGamalEnvelopeError::CurveDisagreement {
            expected_curve: PairingCurveIdentifier::Bls12_381,
            actual_curve: PairingCurveIdentifier::Bn254,
        })
    );
    assert_eq!(
        r_alg_disagree,
        Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
            expected_algebra: alg,
            actual_algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
        })
    );
    assert_eq!(
        r_id_pk,
        Err(ElGamalEnvelopeError::IdentityPublicKeyElement {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        r_zero_sk,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bls12_381,
            }
        ))
    );
    assert_eq!(
        r_dup_sk,
        Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars)
    );
    assert_eq!(
        r_tampered,
        Err(ElGamalEnvelopeError::InconsistentMaterialEncoding)
    );
    assert_eq!(
        r_mismatch_g2,
        Err(ElGamalEnvelopeError::SecretKeyPublicKeyMismatch {
            group: PairingGroupIdentifier::G2,
        })
    );
} // prove_schnorr_pop_refuses_algebra_and_key_hygiene_violations

/// Covers: CR-04, LC-08, BRANCH-POP-PRODUCTS-SUITE-OR-DIGEST-REFUSAL, BRANCH-POP-PRODUCTS-DECODE-OR-VERIFY-REFUSAL, BRANCH-POP-PRODUCTS-VALID
/// Contract: verify_pop_products refuses cross-suite (pk_view.suite_id != pop_view.suite_id) and mismatched public_key_digest registration bundles before algebraic verification, propagates decode/context/Schnorr refusals, and admits matching registration bundles.
/// Arrange: BLS12-381 capability, derived keypair, PoP context, valid curve-backed public-key and PoP products, a public-key product carrying a distinct suite_id, and a PoP product carrying a mismatched public_key_digest.
/// Act: invoke verify_pop_products on suite_id-mismatched, public_key_digest-mismatched, context-algebra-mismatched, and valid registration bundles.
/// Assert: suite mismatch returns SuiteIdDisagreementBetweenPublicKeyAndPop, digest mismatch returns PublicKeyDigestDisagreementInPop, context mismatch returns EnvelopeAlgebraDisagreement, and valid bundle returns Ok(SchnorrPopVerifiedOutput).
#[test]
fn verify_pop_products_enforces_suite_and_digest_binding_and_admits_valid_registration_bundle() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let cap = build_elgamal_envelope_capability(
        pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let alg = EnvelopeAlgebraIdentifier::ElGamalBls12_381;
    let kp = build_elgamal_derived_keypair(&pairing, ElGamalDerivedKeypairOverrides::default());
    let ctx = build_elgamal_pop_context(ElGamalPopContextConstructorParamsOverrides {
        envelope_algebra: Some(alg),
        ..ElGamalPopContextConstructorParamsOverrides::default()
    });
    let k1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::PopNonceK1.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([13_u8]).collect()),
    });
    let k2 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::PopNonceK2.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([17_u8]).collect()),
    });
    let proof = cap
        .prove_schnorr_pop(
            build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
                envelope_algebra: Some(alg),
            }),
            build_prove_schnorr_pop_payload(
                &kp.public_key,
                &kp.secret_key,
                &ctx,
                SecretScalarMaterialInput::CanonicalSecret(&k1),
                SecretScalarMaterialInput::CanonicalSecret(&k2),
                ProveSchnorrPopPayloadOverrides,
            ),
        )
        .expect("valid BLS12-381 Schnorr PoP proves");
    let pk_prod =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: Some(EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    suite_id: None,
                    pk1_g1: Some(
                        <[u8; 128]>::try_from(kp.public_key.pk1_g1_evm_bytes.as_slice())
                            .expect("128-byte BLS12-381 G1"),
                    ),
                    pk2_g2: Some(
                        <[u8; 256]>::try_from(kp.public_key.pk2_g2_evm_bytes.as_slice())
                            .expect("256-byte BLS12-381 G2"),
                    ),
                }),
            )),
        });
    let pop_prod = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
        view: Some(PopStatementView::SchnorrBls12_381Pop(
            build_schnorr_bls12_381_pop_statement_view(SchnorrBls12_381PopStatementViewOverrides {
                public_key_digest: Some(proof.public_key_digest),
                commitment_r1_g1: Some(
                    <[u8; 128]>::try_from(proof.commitment_r1_g1_evm_bytes.as_slice())
                        .expect("128-byte BLS12-381 R1"),
                ),
                response_s1: Some(proof.response_s1_be_bytes),
                commitment_r2_g2: Some(
                    <[u8; 256]>::try_from(proof.commitment_r2_g2_evm_bytes.as_slice())
                        .expect("256-byte BLS12-381 R2"),
                ),
                response_s2: Some(proof.response_s2_be_bytes),
                ..SchnorrBls12_381PopStatementViewOverrides::default()
            }),
        )),
    });

    // Obtain a distinct CompatibilitySuiteId from proptest strategy on EnvelopePublicKeyProduct
    let mut runner = TestRunner::new(Config::default());
    let strat = arb_envelope_public_key_product_for_form(
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
    );
    let sampled_pk = strat
        .new_tree(&mut runner)
        .expect("proptest strategy builds sample tree")
        .current();
    let sampled_view = sampled_pk
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
        })
        .expect("sampled public key product decodes");
    let EnvelopePublicKeyView::ElGamalBls12_381Recipient(sampled_bls_view) = sampled_view else {
        panic!("expected ElGamalBls12_381Recipient view");
    };
    let other_suite_pk_prod =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: Some(EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    suite_id: Some(sampled_bls_view.suite_id),
                    pk1_g1: Some(
                        <[u8; 128]>::try_from(kp.public_key.pk1_g1_evm_bytes.as_slice())
                            .expect("128-byte G1"),
                    ),
                    pk2_g2: Some(
                        <[u8; 256]>::try_from(kp.public_key.pk2_g2_evm_bytes.as_slice())
                            .expect("256-byte G2"),
                    ),
                }),
            )),
        });

    let wrong_digest_pop_prod =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
            view: Some(PopStatementView::SchnorrBls12_381Pop(
                build_schnorr_bls12_381_pop_statement_view(
                    SchnorrBls12_381PopStatementViewOverrides {
                        public_key_digest: Some([0x99_u8; BYTES64_DIGEST_LENGTH]),
                        ..SchnorrBls12_381PopStatementViewOverrides::default()
                    },
                ),
            )),
        });

    let wrong_ctx = build_elgamal_pop_context(ElGamalPopContextConstructorParamsOverrides {
        envelope_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
        ..ElGamalPopContextConstructorParamsOverrides::default()
    });
    let wrong_form_pop =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
            view: None,
        });

    // Act
    let r_suite_mismatch = cap.verify_pop_products(
        build_verify_pop_products_params(VerifyPopProductsParamsOverrides {
            expected_algebra: Some(alg),
        }),
        build_verify_pop_products_payload(
            &other_suite_pk_prod,
            &pop_prod,
            &ctx,
            VerifyPopProductsPayloadOverrides,
        ),
    );
    let r_digest_mismatch = cap.verify_pop_products(
        build_verify_pop_products_params(VerifyPopProductsParamsOverrides {
            expected_algebra: Some(alg),
        }),
        build_verify_pop_products_payload(
            &pk_prod,
            &wrong_digest_pop_prod,
            &ctx,
            VerifyPopProductsPayloadOverrides,
        ),
    );
    let r_ctx_mismatch = cap.verify_pop_products(
        build_verify_pop_products_params(VerifyPopProductsParamsOverrides {
            expected_algebra: Some(alg),
        }),
        build_verify_pop_products_payload(
            &pk_prod,
            &pop_prod,
            &wrong_ctx,
            VerifyPopProductsPayloadOverrides,
        ),
    );
    let r_decode_err = cap.verify_pop_products(
        build_verify_pop_products_params(VerifyPopProductsParamsOverrides {
            expected_algebra: Some(alg),
        }),
        build_verify_pop_products_payload(
            &pk_prod,
            &wrong_form_pop,
            &ctx,
            VerifyPopProductsPayloadOverrides,
        ),
    );
    let r_valid = cap
        .verify_pop_products(
            build_verify_pop_products_params(VerifyPopProductsParamsOverrides {
                expected_algebra: Some(alg),
            }),
            build_verify_pop_products_payload(
                &pk_prod,
                &pop_prod,
                &ctx,
                VerifyPopProductsPayloadOverrides,
            ),
        )
        .expect("matching BLS12-381 public key and PoP products verify");

    // Assert
    assert_eq!(
        r_suite_mismatch,
        Err(ElGamalEnvelopeError::SuiteIdDisagreementBetweenPublicKeyAndPop)
    );
    assert_eq!(
        r_digest_mismatch,
        Err(ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop)
    );
    assert_eq!(
        r_ctx_mismatch,
        Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
            expected_algebra: alg,
            actual_algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
        })
    );
    assert_eq!(
        r_decode_err,
        Err(ElGamalEnvelopeError::EnvelopeForms(
            EnvelopeFormsError::PopStatementFormMismatch {
                expected_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
                actual_form: PopStatementFormDescriptor::SchnorrBn254Pop,
            }
        ))
    );
    assert_eq!(r_valid.envelope_algebra, alg);
    assert_eq!(
        r_valid.verifier_form,
        PairingVerifierFormIdentifier::BothSourceGroupsMsm
    );
} // verify_pop_products_enforces_suite_and_digest_binding_and_admits_valid_registration_bundle
