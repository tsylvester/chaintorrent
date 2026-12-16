//! Unit tests for `decode_credential_material`, `decode_wrap_coins_product`, and `decode_envelope_product`.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseScope, SingleUseWrapperError,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    BN254_SCALAR_MODULUS_BE, PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
};
use protocol_products::credential_forms::{
    BonehBoyenBn254CredentialMaterialViewOverrides, CredentialForm, CredentialFormsError,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor, CredentialView,
    IdentityScope, SingleUseCredentialProductConstructorParamsOverrides,
    build_boneh_boyen_bn254_credential_material_view, build_credential_product,
    build_single_use_credential_product,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBn254EnvelopeViewOverrides, ElGamalWrapCoinsViewOverrides, EnvelopeAlgebraIdentifier,
    EnvelopeFormsError, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeView, WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides,
    WrapCoinsView, build_elgamal_bn254_envelope_view, build_elgamal_wrap_coins_view,
    build_envelope_product, build_wrap_coins_product,
};

use super::test_field_math::cofactor_coset_evm_point_bytes;
use super::test_support_hasher::SyntheticScalarHashBackend;
use super::test_support_models::SyntheticPairingBackend;
use super::{
    DecodeCredentialMaterialParamsOverrides, DecodeCredentialMaterialPayloadOverrides,
    DecodeEnvelopeProductParamsOverrides, DecodeEnvelopeProductPayloadOverrides,
    DecodeWrapCoinsProductParamsOverrides, DecodeWrapCoinsProductPayloadOverrides,
    ElGamalClassicalUnwrapOutputOverrides, ElGamalClassicalWrapOutputOverrides,
    ElGamalCredentialMaterialOverrides, ElGamalCredentialSource,
    ElGamalEnvelopeCapabilityConstructorParamsOverrides, ElGamalEnvelopeError, ElGamalSecretSlot,
    ElGamalWrapCoinsMaterialOverrides, IElGamalEnvelopeCapability,
    build_decode_credential_material_params, build_decode_credential_material_payload,
    build_decode_envelope_product_params, build_decode_envelope_product_payload,
    build_decode_wrap_coins_product_params, build_decode_wrap_coins_product_payload,
    build_elgamal_classical_unwrap_output, build_elgamal_classical_wrap_output,
    build_elgamal_credential_material, build_elgamal_envelope_capability,
    build_elgamal_wrap_coins_material,
};

/// Covers: CR-04, BRANCH-DELIVERY-DECODE-ALGEBRA-OR-FORM-REFUSAL
/// Contract: decode_credential_material, decode_wrap_coins_product, and decode_envelope_product refuse non-pairing algebras, cross-curve pairing algebras, non-pairing C12-MP credential forms, and incompatible (envelope_algebra, expected_credential_form) combinations ahead of receipt decoding.
/// Arrange: BN254 ElGamalEnvelopeCapability and built credential, wrap-coins, and envelope products.
/// Act: evaluate decode_credential_material, decode_wrap_coins_product, and decode_envelope_product across non-pairing algebra, cross-curve BLS12-381 algebra, C12MpCat5Asset form, and mismatched (ElGamalBn254, AlternativeDDualEntitlement) pair.
/// Assert: each call returns exact NonPairingEnvelopeAlgebra, EnvelopeAlgebraIncompatibleWithCurve, NonPairingCredentialForm, or CredentialFormIncompatibleWithAlgebra errors.
#[test]
fn delivery_decoders_refuse_non_pairing_cross_curve_and_incompatible_credential_forms() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let cap = build_elgamal_envelope_capability(
        pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let unwrap_out = build_elgamal_classical_unwrap_output(
        &pairing,
        ElGamalClassicalUnwrapOutputOverrides::default(),
    );
    let wrap_out = build_elgamal_classical_wrap_output(
        &pairing,
        ElGamalClassicalWrapOutputOverrides::default(),
    );

    // Act
    let r_non_pairing = cap.decode_credential_material(
        build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
            expected_credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
        }),
        build_decode_credential_material_payload(
            ElGamalCredentialSource::Credential(&unwrap_out.credential_product),
            DecodeCredentialMaterialPayloadOverrides,
        ),
    );
    let r_cross_curve = cap.decode_wrap_coins_product(
        build_decode_wrap_coins_product_params(DecodeWrapCoinsProductParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBls12_381),
            expected_credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
        }),
        build_decode_wrap_coins_product_payload(
            &wrap_out.wrap_coins_product,
            DecodeWrapCoinsProductPayloadOverrides,
        ),
    );
    let r_non_pairing_form = cap.decode_envelope_product(
        build_decode_envelope_product_params(DecodeEnvelopeProductParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBn254),
            expected_credential_form: Some(CredentialForm::C12MpCat5Asset),
        }),
        build_decode_envelope_product_payload(
            &wrap_out.envelope_product,
            DecodeEnvelopeProductPayloadOverrides,
        ),
    );
    let r_incompat_pair = cap.decode_credential_material(
        build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBn254),
            expected_credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
        }),
        build_decode_credential_material_payload(
            ElGamalCredentialSource::Credential(&unwrap_out.credential_product),
            DecodeCredentialMaterialPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        r_non_pairing,
        Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
        })
    );
    assert_eq!(
        r_cross_curve,
        Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        })
    );
    assert_eq!(
        r_non_pairing_form,
        Err(ElGamalEnvelopeError::NonPairingCredentialForm {
            credential_form: CredentialForm::C12MpCat5Asset,
        })
    );
    assert_eq!(
        r_incompat_pair,
        Err(
            ElGamalEnvelopeError::CredentialFormIncompatibleWithAlgebra {
                envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
                credential_form: CredentialForm::AlternativeDDualEntitlement,
            }
        )
    );
} // delivery_decoders_refuse_non_pairing_cross_curve_and_incompatible_credential_forms

/// Covers: CR-04, BRANCH-CREDENTIAL-DECODE-RECEIPT-OR-SUBGROUP-REFUSAL, BRANCH-CREDENTIAL-DECODE-VALID, BRANCH-WRAP-COINS-DECODE-RECEIPT-OR-SCALAR-REFUSAL, BRANCH-WRAP-COINS-DECODE-VALID, BRANCH-ENVELOPE-DECODE-RECEIPT-OR-SUBGROUP-REFUSAL, BRANCH-ENVELOPE-DECODE-VALID
/// Contract: decode_credential_material, decode_wrap_coins_product, and decode_envelope_product borrow-decode multi-use and single-use products without premature consumption, map identity/subgroup/scalar violations to typed errors, and emit MemoryOnly DecryptedCredential and scoped SingleUseWrapper wrap-coins material.
/// Arrange: BN254 capability, valid CredentialProduct, SingleUseCredentialProduct, WrapCoinsProduct (Asset and Entitlement), and EnvelopeProduct, plus form-mismatched, cofactor-coset, and unreduced-coin products.
/// Act: decode valid and invalid credential, wrap-coins, and envelope products, and subsequently commit borrowed SingleUseCredentialProduct and WrapCoinsProduct handles to prove non-consumption.
/// Assert: refusals return exact CredentialForms, EnvelopeForms, PairingCapability, and Identity*Element errors, borrowed single-use products remain committable, DecryptedCredential SecretWrappers refuse persistent custody, and Asset vs Entitlement coin SingleUseWrappers enforce holder-assisted grant gating.
#[test]
fn delivery_decoders_preserve_single_use_custody_and_enforce_subgroup_and_coin_bounds() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let cap = build_elgamal_envelope_capability(
        pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let cred_mat =
        build_elgamal_credential_material(&pairing, ElGamalCredentialMaterialOverrides::default());
    let su_cred_prod =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
            view: Some(CredentialView::BonehBoyenBn254Asset(
                build_boneh_boyen_bn254_credential_material_view(
                    BonehBoyenBn254CredentialMaterialViewOverrides {
                        parameter_set_digest: None,
                        point_a_g1: Some(cred_mat.point_a_g1_secret.clone()),
                        point_b_g2: Some(cred_mat.point_b_g2_secret.clone()),
                    },
                ),
            )),
        });
    let wrong_form_cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Entitlement),
        view: None,
    });
    let coset_g1 =
        cofactor_coset_evm_point_bytes(PairingCurveIdentifier::Bn254, PairingGroupIdentifier::G1);
    let coset_cred_prod = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
        view: Some(CredentialView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_credential_material_view(
                BonehBoyenBn254CredentialMaterialViewOverrides {
                    parameter_set_digest: None,
                    point_a_g1: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                                declared_byte_length: 64,
                            }),
                            secret_bytes: Some(coset_g1.clone()),
                        },
                    )),
                    point_b_g2: Some(cred_mat.point_b_g2_secret.clone()),
                },
            ),
        )),
    });

    let asset_wrap_out = build_elgamal_classical_wrap_output(
        &pairing,
        ElGamalClassicalWrapOutputOverrides::default(),
    );
    let ent_coins_mat = build_elgamal_wrap_coins_material(
        &pairing,
        ElGamalWrapCoinsMaterialOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
            ..ElGamalWrapCoinsMaterialOverrides::default()
        },
    );
    let ent_coins_prod = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal),
        view: Some(WrapCoinsView::BonehBoyenBn254EntitlementElGamal(
            build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
                parameter_set_digest: None,
                coin_rho: Some(ent_coins_mat.coin_rho_secret.clone()),
                coin_sigma: Some(ent_coins_mat.coin_sigma_secret.clone()),
            }),
        )),
    });
    let unreduced_coins_prod =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal),
            view: Some(WrapCoinsView::BonehBoyenBn254AssetElGamal(
                build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                    parameter_set_digest: None,
                    coin_rho: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                ElGamalSecretSlot::WrapCoinRho.canonical_secret_form(),
                            ),
                            secret_bytes: Some(BN254_SCALAR_MODULUS_BE.to_vec()),
                        },
                    )),
                    coin_sigma: Some(asset_wrap_out.wrap_coins.coin_sigma_secret.clone()),
                }),
            )),
        });

    let coset_env_prod = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal),
        view: Some(EnvelopeView::BonehBoyenBn254AssetElGamal(
            build_elgamal_bn254_envelope_view(ElGamalBn254EnvelopeViewOverrides {
                credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                c1_g1: Some(<[u8; 64]>::try_from(coset_g1.as_slice()).expect("64-byte coset G1")),
                c2_g1: Some(
                    <[u8; 64]>::try_from(asset_wrap_out.ciphertext.c2_g1_evm_bytes.as_slice())
                        .expect("64-byte C2"),
                ),
                d1_g2: Some(
                    <[u8; 128]>::try_from(asset_wrap_out.ciphertext.d1_g2_evm_bytes.as_slice())
                        .expect("128-byte D1"),
                ),
                d2_g2: Some(
                    <[u8; 128]>::try_from(asset_wrap_out.ciphertext.d2_g2_evm_bytes.as_slice())
                        .expect("128-byte D2"),
                ),
                ..ElGamalBn254EnvelopeViewOverrides::default()
            }),
        )),
    });

    // Act
    let cred_form_err = cap.decode_credential_material(
        build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides::default()),
        build_decode_credential_material_payload(
            ElGamalCredentialSource::Credential(&wrong_form_cred),
            DecodeCredentialMaterialPayloadOverrides,
        ),
    );
    let cred_coset_err = cap.decode_credential_material(
        build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides::default()),
        build_decode_credential_material_payload(
            ElGamalCredentialSource::Credential(&coset_cred_prod),
            DecodeCredentialMaterialPayloadOverrides,
        ),
    );
    let cred_decoded = cap
        .decode_credential_material(
            build_decode_credential_material_params(
                DecodeCredentialMaterialParamsOverrides::default(),
            ),
            build_decode_credential_material_payload(
                ElGamalCredentialSource::SingleUseCredential(&su_cred_prod),
                DecodeCredentialMaterialPayloadOverrides,
            ),
        )
        .expect("SingleUseCredentialProduct decodes non-consumingly");
    let su_cred_commit = su_cred_prod.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::HolderAssistedGrantEmission,
    });

    let coins_form_err = cap.decode_wrap_coins_product(
        build_decode_wrap_coins_product_params(DecodeWrapCoinsProductParamsOverrides::default()),
        build_decode_wrap_coins_product_payload(
            &ent_coins_prod,
            DecodeWrapCoinsProductPayloadOverrides,
        ),
    );
    let coins_scalar_err = cap.decode_wrap_coins_product(
        build_decode_wrap_coins_product_params(DecodeWrapCoinsProductParamsOverrides::default()),
        build_decode_wrap_coins_product_payload(
            &unreduced_coins_prod,
            DecodeWrapCoinsProductPayloadOverrides,
        ),
    );
    let asset_coins_decoded = cap
        .decode_wrap_coins_product(
            build_decode_wrap_coins_product_params(DecodeWrapCoinsProductParamsOverrides::default()),
            build_decode_wrap_coins_product_payload(
                &asset_wrap_out.wrap_coins_product,
                DecodeWrapCoinsProductPayloadOverrides,
            ),
        )
        .expect("asset WrapCoinsProduct decodes");
    let ent_coins_decoded = cap
        .decode_wrap_coins_product(
            build_decode_wrap_coins_product_params(DecodeWrapCoinsProductParamsOverrides {
                envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBn254),
                expected_credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
            }),
            build_decode_wrap_coins_product_payload(
                &ent_coins_prod,
                DecodeWrapCoinsProductPayloadOverrides,
            ),
        )
        .expect("entitlement WrapCoinsProduct decodes");
    let asset_coins_prod_commit = asset_wrap_out
        .wrap_coins_product
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        });

    let env_coset_err = cap.decode_envelope_product(
        build_decode_envelope_product_params(DecodeEnvelopeProductParamsOverrides::default()),
        build_decode_envelope_product_payload(
            &coset_env_prod,
            DecodeEnvelopeProductPayloadOverrides,
        ),
    );
    let env_decoded = cap
        .decode_envelope_product(
            build_decode_envelope_product_params(DecodeEnvelopeProductParamsOverrides::default()),
            build_decode_envelope_product_payload(
                &asset_wrap_out.envelope_product,
                DecodeEnvelopeProductPayloadOverrides,
            ),
        )
        .expect("valid BN254 EnvelopeProduct decodes");

    // Assert
    assert_eq!(
        cred_form_err,
        Err(ElGamalEnvelopeError::CredentialForms(
            CredentialFormsError::CredentialProductFormMismatch {
                expected_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
                actual_form: CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
            }
        ))
    );
    assert_eq!(
        cred_coset_err,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            }
        ))
    );
    assert_eq!(cred_decoded, cred_mat);
    assert_eq!(
        cred_decoded.point_a_g1_secret.expose_for_custody(),
        Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::DecryptedCredential,
        })
    );
    assert!(su_cred_commit.is_ok());

    assert_eq!(
        coins_form_err,
        Err(ElGamalEnvelopeError::EnvelopeForms(
            EnvelopeFormsError::WrapCoinsFormMismatch {
                expected_form: WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal,
                actual_form: WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal,
            }
        ))
    );
    assert_eq!(
        coins_scalar_err,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bn254,
            }
        ))
    );
    assert_eq!(asset_coins_decoded.identity_scope, IdentityScope::Asset);
    assert!(
        asset_coins_decoded
            .coin_rho_single_use
            .admit_holder_assisted_grant()
            .is_ok()
    );
    assert_eq!(ent_coins_decoded.identity_scope, IdentityScope::Entitlement);
    assert_eq!(
        ent_coins_decoded
            .coin_rho_single_use
            .admit_holder_assisted_grant(),
        Err(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        })
    );
    assert!(asset_coins_prod_commit.is_ok());

    assert_eq!(
        env_coset_err,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            }
        ))
    );
    assert_eq!(env_decoded, asset_wrap_out.ciphertext);
} // delivery_decoders_preserve_single_use_custody_and_enforce_subgroup_and_coin_bounds
