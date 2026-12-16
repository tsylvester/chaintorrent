//! Unit tests for `wrap_credential_material`, `wrap_classical_credential`, `unwrap_envelope_material`, and `unwrap_classical_envelope`.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    GroupConstantParams, GroupConstantPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, PairingCurveIdentifier, PairingGroupIdentifier,
    PairingScalarBuilderOverrides, ScalarUnaryParams, ScalarUnaryPayload, build_pairing_scalar,
};
use protocol_products::credential_forms::{
    BonehBoyenBn254CredentialMaterialViewOverrides, CredentialForm,
    CredentialProductFormDescriptor, CredentialProductReceiptParams, CredentialView,
    SingleUseCredentialProductConstructorParamsOverrides, SingleUseCredentialProductReceiptParams,
    build_boneh_boyen_bn254_credential_material_view, build_single_use_credential_product,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBn254PublicKeyViewOverrides, ElGamalRecipientSecretKeyViewOverrides,
    EnvelopeAlgebraIdentifier, EnvelopeFormsError, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyView,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyView, build_elgamal_bn254_public_key_view,
    build_elgamal_recipient_secret_key_view, build_envelope_public_key_product,
    build_envelope_secret_key_product,
};

use super::test_support_hasher::SyntheticScalarHashBackend;
use super::test_support_models::SyntheticPairingBackend;
use super::{
    BYTES64_DIGEST_LENGTH, ElGamalCiphertextMaterialOverrides, ElGamalCredentialMaterialOverrides,
    ElGamalCredentialSource, ElGamalDerivedKeypairOverrides,
    ElGamalEnvelopeCapabilityConstructorParamsOverrides, ElGamalEnvelopeError, ElGamalSecretSlot,
    IElGamalEnvelopeCapability, SecretScalarMaterialInput, UnwrapClassicalEnvelopeParamsOverrides,
    UnwrapClassicalEnvelopePayloadOverrides, UnwrapEnvelopeMaterialParamsOverrides,
    UnwrapEnvelopeMaterialPayloadOverrides, WrapClassicalCredentialParamsOverrides,
    WrapClassicalCredentialPayloadOverrides, WrapCredentialMaterialParamsOverrides,
    WrapCredentialMaterialPayloadOverrides, build_elgamal_ciphertext_material,
    build_elgamal_credential_material, build_elgamal_derived_keypair,
    build_elgamal_envelope_capability, build_unwrap_classical_envelope_params,
    build_unwrap_classical_envelope_payload, build_unwrap_envelope_material_params,
    build_unwrap_envelope_material_payload, build_wrap_classical_credential_params,
    build_wrap_classical_credential_payload, build_wrap_credential_material_params,
    build_wrap_credential_material_payload,
};

/// Covers: CR-04, LC-08, BRANCH-WRAP-MATERIAL-COMPATIBILITY-OR-IDENTITY-REFUSAL, BRANCH-WRAP-MATERIAL-COIN-SEED-OR-DUPLICATE-REFUSAL, BRANCH-WRAP-MATERIAL-IDENTITY-CIPHERTEXT-REFUSAL, BRANCH-WRAP-MATERIAL-VALID, BRANCH-WRAP-CLASSICAL-DUAL-OR-INPUT-REFUSAL, BRANCH-WRAP-CLASSICAL-VALID, BRANCH-UNWRAP-MATERIAL-COMPATIBILITY-OR-HYGIENE-REFUSAL, BRANCH-UNWRAP-MATERIAL-IDENTITY-CREDENTIAL-REFUSAL, BRANCH-UNWRAP-MATERIAL-VALID, BRANCH-UNWRAP-CLASSICAL-DUAL-OR-INPUT-REFUSAL, BRANCH-UNWRAP-CLASSICAL-VALID
/// Contract: material and classical ElGamal wrap/unwrap enforce compatibility, non-identity points, distinct nonzero coins (rho != sigma), non-identity ciphertexts/recovered credentials, non-consuming single-use credential/seed borrows, DualModuleLweBls12_381 classical-product refusal vs pairing-half material round-trip, and parameter_set_digest preservation.
/// Arrange: BN254 and BLS12-381 capabilities, derived keypairs, credentials (including A == pk1^{-rho} triggering C2 == O_G1), single-use/public/duplicate coin seeds, and C2 == C1^x identity-recovery ciphertext.
/// Act: execute wrap_credential_material, wrap_classical_credential, unwrap_envelope_material, and unwrap_classical_envelope across refusal and round-trip paths on BN254 and BLS12-381.
/// Assert: every refusal returns its exact ElGamalEnvelopeError without consuming single-use wrappers, and material/classical wrap/unwrap recover the exact bearer credential (A, B) while preserving parameter_set_digest.
#[test]
fn wrap_and_unwrap_material_and_classical_products_round_trip_and_refuse_degenerate_inputs() {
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

    let bn_kp =
        build_elgamal_derived_keypair(&bn_pairing, ElGamalDerivedKeypairOverrides::default());
    let bn_cred = build_elgamal_credential_material(
        &bn_pairing,
        ElGamalCredentialMaterialOverrides::default(),
    );
    let rho_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::WrapCoinRho.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([19_u8]).collect()),
    });
    let rho_dup_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::WrapCoinSigma.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([19_u8]).collect()),
    });
    let sigma_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: ElGamalSecretSlot::WrapCoinSigma.canonical_secret_form(),
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(ElGamalSecretSlot::WrapCoinSigma.canonical_secret_form()),
                secret_bytes: Some([0_u8; 31].into_iter().chain([23_u8]).collect()),
            },
        ))),
    });
    let sigma_su_form = sigma_su.form_descriptor();
    let pub_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let pub_form = pub_su.form_descriptor();

    let id_g1 = bn_pairing.g1_identity(GroupConstantParams, GroupConstantPayload);
    let id_cred = build_elgamal_credential_material(
        &bn_pairing,
        ElGamalCredentialMaterialOverrides {
            point_a_g1: Some(id_g1),
            ..ElGamalCredentialMaterialOverrides::default()
        },
    );

    let rho_scalar = build_pairing_scalar(
        &bn_pairing,
        PairingScalarBuilderOverrides { seed: Some(19) },
    );
    let neg_rho = bn_pairing.scalar_neg(
        ScalarUnaryParams,
        ScalarUnaryPayload {
            scalar: &rho_scalar,
        },
    );
    let cancelling_a = bn_pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &bn_kp.public_key.pk1_g1,
            scalar: &neg_rho,
        },
    );
    let cancelling_cred = build_elgamal_credential_material(
        &bn_pairing,
        ElGamalCredentialMaterialOverrides {
            point_a_g1: Some(cancelling_a),
            ..ElGamalCredentialMaterialOverrides::default()
        },
    );

    // Act
    let r_wrap_id_cred = bn_cap.wrap_credential_material(
        build_wrap_credential_material_params(WrapCredentialMaterialParamsOverrides::default()),
        build_wrap_credential_material_payload(
            &bn_kp.public_key,
            &id_cred,
            SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &sigma_su,
                accepted_form: sigma_su_form,
            },
            WrapCredentialMaterialPayloadOverrides,
        ),
    );
    let r_wrap_pub_coin = bn_cap.wrap_credential_material(
        build_wrap_credential_material_params(WrapCredentialMaterialParamsOverrides::default()),
        build_wrap_credential_material_payload(
            &bn_kp.public_key,
            &bn_cred,
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &pub_su,
                accepted_form: pub_form,
            },
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &sigma_su,
                accepted_form: sigma_su_form,
            },
            WrapCredentialMaterialPayloadOverrides,
        ),
    );
    let r_wrap_dup_coin = bn_cap.wrap_credential_material(
        build_wrap_credential_material_params(WrapCredentialMaterialParamsOverrides::default()),
        build_wrap_credential_material_payload(
            &bn_kp.public_key,
            &bn_cred,
            SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
            SecretScalarMaterialInput::CanonicalSecret(&rho_dup_sw),
            WrapCredentialMaterialPayloadOverrides,
        ),
    );
    let r_wrap_id_ct = bn_cap.wrap_credential_material(
        build_wrap_credential_material_params(WrapCredentialMaterialParamsOverrides::default()),
        build_wrap_credential_material_payload(
            &bn_kp.public_key,
            &cancelling_cred,
            SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &sigma_su,
                accepted_form: sigma_su_form,
            },
            WrapCredentialMaterialPayloadOverrides,
        ),
    );
    let wrapped_mat = bn_cap
        .wrap_credential_material(
            build_wrap_credential_material_params(WrapCredentialMaterialParamsOverrides::default()),
            build_wrap_credential_material_payload(
                &bn_kp.public_key,
                &bn_cred,
                SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
                SecretScalarMaterialInput::SingleUseCanonical {
                    wrapper: &sigma_su,
                    accepted_form: sigma_su_form,
                },
                WrapCredentialMaterialPayloadOverrides,
            ),
        )
        .expect("valid BN254 material wraps");

    let r_unwrap_form_disagree = bn_cap.unwrap_envelope_material(
        build_unwrap_envelope_material_params(UnwrapEnvelopeMaterialParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBn254),
            credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
        }),
        build_unwrap_envelope_material_payload(
            &bn_kp.secret_key,
            &wrapped_mat.ciphertext,
            UnwrapEnvelopeMaterialPayloadOverrides,
        ),
    );
    let c2_eq_c1_x = bn_pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &wrapped_mat.ciphertext.c1_g1,
            scalar: &bn_kp.secret_key.scalar_x,
        },
    );
    let id_recovery_ct = build_elgamal_ciphertext_material(
        &bn_pairing,
        ElGamalCiphertextMaterialOverrides {
            c1_g1: Some(wrapped_mat.ciphertext.c1_g1.clone()),
            c2_g1: Some(c2_eq_c1_x),
            d1_g2: Some(wrapped_mat.ciphertext.d1_g2.clone()),
            d2_g2: Some(wrapped_mat.ciphertext.d2_g2.clone()),
            ..ElGamalCiphertextMaterialOverrides::default()
        },
    );
    let r_unwrap_id_recovered = bn_cap.unwrap_envelope_material(
        build_unwrap_envelope_material_params(UnwrapEnvelopeMaterialParamsOverrides::default()),
        build_unwrap_envelope_material_payload(
            &bn_kp.secret_key,
            &id_recovery_ct,
            UnwrapEnvelopeMaterialPayloadOverrides,
        ),
    );
    let unwrapped_mat = bn_cap
        .unwrap_envelope_material(
            build_unwrap_envelope_material_params(UnwrapEnvelopeMaterialParamsOverrides::default()),
            build_unwrap_envelope_material_payload(
                &bn_kp.secret_key,
                &wrapped_mat.ciphertext,
                UnwrapEnvelopeMaterialPayloadOverrides,
            ),
        )
        .expect("valid BN254 material unwraps");

    let bn_pk_prod =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient),
            view: Some(EnvelopePublicKeyView::ElGamalBn254Recipient(
                build_elgamal_bn254_public_key_view(ElGamalBn254PublicKeyViewOverrides {
                    suite_id: None,
                    pk1_g1: Some(
                        <[u8; 64]>::try_from(bn_kp.public_key.pk1_g1_evm_bytes.as_slice())
                            .expect("64-byte BN254 G1"),
                    ),
                    pk2_g2: Some(
                        <[u8; 128]>::try_from(bn_kp.public_key.pk2_g2_evm_bytes.as_slice())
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
                    scalar_x: Some(bn_kp.secret_key.scalar_x_secret.clone()),
                    scalar_y: Some(bn_kp.secret_key.scalar_y_secret.clone()),
                }),
            )),
        });
    let su_cred =
        build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
            form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBn254Asset),
            view: Some(CredentialView::BonehBoyenBn254Asset(
                build_boneh_boyen_bn254_credential_material_view(
                    BonehBoyenBn254CredentialMaterialViewOverrides {
                        parameter_set_digest: None,
                        point_a_g1: Some(bn_cred.point_a_g1_secret.clone()),
                        point_b_g2: Some(bn_cred.point_b_g2_secret.clone()),
                    },
                ),
            )),
        });

    let r_wrap_dual_classical = bls_cap.wrap_classical_credential(
        build_wrap_classical_credential_params(WrapClassicalCredentialParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
        }),
        build_wrap_classical_credential_payload(
            &bn_pk_prod,
            ElGamalCredentialSource::SingleUseCredential(&su_cred),
            SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &sigma_su,
                accepted_form: sigma_su_form,
            },
            WrapClassicalCredentialPayloadOverrides::default(),
        ),
    );
    let r_wrap_zero_transcript = bn_cap.wrap_classical_credential(
        build_wrap_classical_credential_params(WrapClassicalCredentialParamsOverrides::default()),
        build_wrap_classical_credential_payload(
            &bn_pk_prod,
            ElGamalCredentialSource::SingleUseCredential(&su_cred),
            SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &sigma_su,
                accepted_form: sigma_su_form,
            },
            WrapClassicalCredentialPayloadOverrides {
                recipient_public_key_digest: None,
                transcript_digest: Some([0_u8; BYTES64_DIGEST_LENGTH]),
            },
        ),
    );
    let classical_wrapped = bn_cap
        .wrap_classical_credential(
            build_wrap_classical_credential_params(
                WrapClassicalCredentialParamsOverrides::default(),
            ),
            build_wrap_classical_credential_payload(
                &bn_pk_prod,
                ElGamalCredentialSource::SingleUseCredential(&su_cred),
                SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
                SecretScalarMaterialInput::SingleUseCanonical {
                    wrapper: &sigma_su,
                    accepted_form: sigma_su_form,
                },
                WrapClassicalCredentialPayloadOverrides::default(),
            ),
        )
        .expect("classical BN254 credential wraps cleanly");
    let r_unwrap_dual_classical = bls_cap.unwrap_classical_envelope(
        build_unwrap_classical_envelope_params(UnwrapClassicalEnvelopeParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::DualModuleLweBls12_381),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
        }),
        build_unwrap_classical_envelope_payload(
            &bn_sk_prod,
            &classical_wrapped.envelope_product,
            UnwrapClassicalEnvelopePayloadOverrides,
        ),
    );
    let classical_unwrapped = bn_cap
        .unwrap_classical_envelope(
            build_unwrap_classical_envelope_params(
                UnwrapClassicalEnvelopeParamsOverrides::default(),
            ),
            build_unwrap_classical_envelope_payload(
                &bn_sk_prod,
                &classical_wrapped.envelope_product,
                UnwrapClassicalEnvelopePayloadOverrides,
            ),
        )
        .expect("classical BN254 envelope unwraps cleanly");

    let su_cred_before_view = su_cred
        .decode_receipt(SingleUseCredentialProductReceiptParams {
            accepted_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        })
        .expect("borrowed single-use credential decodes");
    let unwrapped_view = classical_unwrapped
        .credential_product
        .decode_receipt(CredentialProductReceiptParams {
            accepted_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        })
        .expect("unwrapped CredentialProduct decodes");
    let su_cred_commit = su_cred.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    });
    let sigma_su_commit = sigma_su.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    });

    // Assert
    assert_eq!(
        r_wrap_id_cred,
        Err(ElGamalEnvelopeError::IdentityCredentialElement {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        r_wrap_pub_coin,
        Err(ElGamalEnvelopeError::PublicSingleUseSeedRejected {
            slot: ElGamalSecretSlot::WrapCoinRho,
            actual_form: pub_form,
        })
    );
    assert_eq!(
        r_wrap_dup_coin,
        Err(ElGamalEnvelopeError::DuplicateWrapCoinScalars)
    );
    assert_eq!(
        r_wrap_id_ct,
        Err(ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        r_unwrap_form_disagree,
        Err(ElGamalEnvelopeError::CredentialFormDisagreement {
            expected_form: CredentialForm::BonehBoyenBn254Entitlement,
            actual_form: CredentialForm::BonehBoyenBn254Asset,
        })
    );
    assert_eq!(
        r_unwrap_id_recovered,
        Err(ElGamalEnvelopeError::IdentityRecoveredCredentialElement {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(unwrapped_mat, bn_cred);
    assert_eq!(
        r_wrap_dual_classical,
        Err(
            ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra {
                envelope_algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            }
        )
    );
    assert_eq!(
        r_wrap_zero_transcript,
        Err(ElGamalEnvelopeError::EnvelopeForms(
            EnvelopeFormsError::ZeroWrapCoinsComponent
        ))
    );
    assert_eq!(
        r_unwrap_dual_classical,
        Err(
            ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra {
                envelope_algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            }
        )
    );
    assert_eq!(classical_unwrapped.credential, bn_cred);
    assert_eq!(unwrapped_view, su_cred_before_view);
    assert!(su_cred_commit.is_ok());
    assert!(sigma_su_commit.is_ok());
} // wrap_and_unwrap_material_and_classical_products_round_trip_and_refuse_degenerate_inputs
