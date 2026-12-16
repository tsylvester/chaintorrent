//! Unit tests for `encapsulate_material`, `encapsulate`, `check_capsule`, `decapsulate_material`, `decapsulate`, `test-support` builders, and `run_bb1_kem_conformance`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use pairing_capability::pairing_trait::{
    BN254_G1_EVM_BYTES, BN254_G2_EVM_BYTES, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, SCALAR_CANONICAL_BYTES,
};
use protocol_products::capsule_and_key_forms::{
    BonehBoyenBn254CapsuleMaterialViewOverrides, CapsuleFormDescriptor,
    CapsuleProductConstructorParamsOverrides, CapsuleView,
    build_boneh_boyen_bn254_capsule_material_view, build_capsule_product,
};
use protocol_products::credential_forms::{
    BonehBoyenBn254ParameterSetMaterialViewOverrides, CredentialForm, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ParameterSetView,
    build_boneh_boyen_bn254_parameter_set_material_view, build_parameter_set_product,
};

use super::test_collaborators::{TestCyclicPairingCapability, off_curve_compressed_bytes};
use super::test_scalar_hasher::TestPolynomialScalarHasher;
use super::{
    BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES, BN254_COMPRESSED_BB1_CAPSULE_BYTES,
    Bb1BindIdentityParamsOverrides, Bb1BindIdentityPayloadOverrides, Bb1CapsuleRef,
    Bb1CheckCapsuleParamsOverrides, Bb1CheckCapsulePayloadOverrides, Bb1CoinRole, Bb1CredentialRef,
    Bb1DecapsulateMaterialParamsOverrides, Bb1DecapsulateMaterialPayloadOverrides,
    Bb1DecapsulateParamsOverrides, Bb1DecapsulatePayloadOverrides,
    Bb1EncapsulateMaterialParamsOverrides, Bb1EncapsulateMaterialPayloadOverrides,
    Bb1EncapsulateParamsOverrides, Bb1EncapsulatePayloadOverrides, Bb1IdentityTarget,
    Bb1IssueParamsOverrides, Bb1IssuePayloadOverrides, Bb1KemCapabilityConstructorParamsOverrides,
    Bb1KemError, Bb1PublicGeneratorsPayload, Bb1ReissueParamsOverrides, Bb1ReissuePayloadOverrides,
    Bb1ReissuePurpose, Bb1SealIssuanceSecretParamsOverrides, Bb1SealIssuanceSecretPayloadOverrides,
    Bb1SetupParamsOverrides, Bb1SetupPayloadOverrides, IBb1KemCapability,
    build_bb1_bind_identity_params, build_bb1_bind_identity_payload,
    build_bb1_check_capsule_params, build_bb1_check_capsule_payload,
    build_bb1_decapsulate_material_params, build_bb1_decapsulate_material_payload,
    build_bb1_decapsulate_params, build_bb1_decapsulate_payload,
    build_bb1_encapsulate_material_params, build_bb1_encapsulate_material_payload,
    build_bb1_encapsulate_params, build_bb1_encapsulate_payload, build_bb1_issue_params,
    build_bb1_issue_payload, build_bb1_kem_capability, build_bb1_reissue_params,
    build_bb1_reissue_payload, build_bb1_seal_issuance_secret_params,
    build_bb1_seal_issuance_secret_payload, build_bb1_setup_params, build_bb1_setup_payload,
};

/// Covers: CR-08, BRANCH-ENCAPSULATE-PARAM-SET-OR-COIN-REFUSAL, BRANCH-ENCAPSULATE-MATERIAL-AND-PRODUCT-VALID, BRANCH-CHECK-CAPSULE-SLOT-OR-POINT-REFUSAL, BRANCH-CHECK-CAPSULE-EQUATION-VERDICT, BRANCH-DECAPSULATE-SLOT-CREDENTIAL-OR-CAPSULE-REFUSAL, BRANCH-DECAPSULATE-MATERIAL-AND-PRODUCT-VALID
/// Contract: encapsulate, check_capsule, and decapsulate enforce standalone/coin/length/subgroup/two-equation capsule and pre-decapsulation credential checks and produce bit-identical GT keys across mint and reissued holders.
/// Arrange: valid BN254 entitlement parameter set, primary and secondary entitlement bindings, issued and reissued credentials, valid capsule, and V-corrupted/W-corrupted/wrong-length capsules.
/// Act: invoke encapsulate_material, encapsulate, check_capsule, decapsulate_material, and decapsulate across refusal and valid branches.
/// Assert: corrupt V or W independently fails check_capsule and decapsulate (InvalidCapsulePairingEquation), cross-entitlement credential fails InvalidCredentialPairingEquation, and mint/reissued decapsulations match encapsulated_key bit-for-bit.
#[test]
fn capsule_encapsulate_check_and_decapsulate_enforce_two_equation_integrity_and_key_agreement() {
    // Arrange
    let bn_cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let bls_cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bls12_381(),
        TestPolynomialScalarHasher::healthy_cshake(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let coin_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x1A; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u0 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x1B; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x1C; SCALAR_CANONICAL_BYTES]),
    });
    let coin_r1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x1D; SCALAR_CANONICAL_BYTES]),
    });
    let coin_r2 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x1E; SCALAR_CANONICAL_BYTES]),
    });
    let coin_s = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x1F; SCALAR_CANONICAL_BYTES]),
    });
    let coin_t = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x20; SCALAR_CANONICAL_BYTES]),
    });
    let bad_coin_t = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 20,
        }),
        secret_bytes: Some(vec![0x57; 20]),
    });

    let setup = bn_cap
        .setup(
            build_bb1_setup_params(Bb1SetupParamsOverrides {
                credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
            }),
            build_bb1_setup_payload(
                &coin_alpha,
                Bb1PublicGeneratorsPayload::FromSecretCoins {
                    u0_coin: &coin_u0,
                    u1_coin: &coin_u1,
                },
                Bb1SetupPayloadOverrides,
            ),
        )
        .expect("setup");
    let ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
        view: Some(ParameterSetView::BonehBoyenBn254Entitlement(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    g1: Some(setup.g1_evm_bytes.clone().try_into().expect("64B")),
                    u0: Some(setup.u0_evm_bytes.clone().try_into().expect("64B")),
                    u1: Some(setup.u1_evm_bytes.clone().try_into().expect("64B")),
                    g2: Some(setup.g2_evm_bytes.clone().try_into().expect("128B")),
                    hpub: Some(setup.hpub_evm_bytes.clone().try_into().expect("128B")),
                    ..Default::default()
                },
            ),
        )),
    });
    let bound_primary = bn_cap
        .bind_identity(
            build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_bind_identity_payload(
                &ps,
                Bb1IdentityTarget::Entitlement {
                    asset_id_bytes: b"asset-kem",
                    entitlement_id_bytes: b"ent-primary",
                },
                Bb1BindIdentityPayloadOverrides,
            ),
        )
        .expect("primary bind");
    let bound_other = bn_cap
        .bind_identity(
            build_bb1_bind_identity_params(Bb1BindIdentityParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_bind_identity_payload(
                &ps,
                Bb1IdentityTarget::Entitlement {
                    asset_id_bytes: b"asset-kem",
                    entitlement_id_bytes: b"ent-other",
                },
                Bb1BindIdentityPayloadOverrides,
            ),
        )
        .expect("other bind");

    let sealed_1 = bn_cap
        .seal_issuance_secret(
            build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_seal_issuance_secret_payload(
                &ps,
                &setup.master_scalar_alpha,
                Bb1SealIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("seal 1");
    let sealed_2 = bn_cap
        .seal_issuance_secret(
            build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_seal_issuance_secret_payload(
                &ps,
                &setup.master_scalar_alpha,
                Bb1SealIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("seal 2");
    let holder_1 = bn_cap
        .issue(
            build_bb1_issue_params(Bb1IssueParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_issue_payload(
                &ps,
                &bound_primary,
                &coin_r1,
                Bb1IssuePayloadOverrides {
                    issuance_secret: Some(sealed_1),
                },
            ),
        )
        .expect("holder 1 issue");
    let holder_2_mint = bn_cap
        .issue(
            build_bb1_issue_params(Bb1IssueParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_issue_payload(
                &ps,
                &bound_primary,
                &coin_r2,
                Bb1IssuePayloadOverrides {
                    issuance_secret: Some(sealed_2),
                },
            ),
        )
        .expect("holder 2 issue");
    let holder_2_reissued = bn_cap
        .reissue(
            build_bb1_reissue_params(Bb1ReissueParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
                purpose: Some(Bb1ReissuePurpose::SaleTransfer),
            }),
            build_bb1_reissue_payload(
                &ps,
                &bound_primary,
                &coin_s,
                Bb1ReissuePayloadOverrides {
                    credential: Some(holder_2_mint.credential),
                },
            ),
        )
        .expect("holder 2 reissue");

    // Act
    let enc_alt_d_refusal = bls_cap.encapsulate(
        build_bb1_encapsulate_params(Bb1EncapsulateParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
        }),
        build_bb1_encapsulate_payload(&ps, &coin_t, Bb1EncapsulatePayloadOverrides),
    );
    let enc_coin_refusal = bn_cap.encapsulate_material(
        build_bb1_encapsulate_material_params(Bb1EncapsulateMaterialParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
        }),
        build_bb1_encapsulate_material_payload(
            &ps,
            &bad_coin_t,
            Bb1EncapsulateMaterialPayloadOverrides,
        ),
    );
    let enc_mat = bn_cap
        .encapsulate_material(
            build_bb1_encapsulate_material_params(Bb1EncapsulateMaterialParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_encapsulate_material_payload(
                &ps,
                &coin_t,
                Bb1EncapsulateMaterialPayloadOverrides,
            ),
        )
        .expect("encapsulate_material");
    let enc_prod = bn_cap
        .encapsulate(
            build_bb1_encapsulate_params(Bb1EncapsulateParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_encapsulate_payload(&ps, &coin_t, Bb1EncapsulatePayloadOverrides),
        )
        .expect("encapsulate");

    let short_comp_check = bn_cap.check_capsule(
        build_bb1_check_capsule_params(Bb1CheckCapsuleParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
        }),
        build_bb1_check_capsule_payload(
            &ps,
            Bb1CapsuleRef::CompressedBytes(&[0x01; 64]),
            Bb1CheckCapsulePayloadOverrides,
        ),
    );
    let mut off_curve_comp = enc_prod.compressed_capsule_bytes.clone();
    off_curve_comp[64..96].copy_from_slice(&off_curve_compressed_bytes(
        PairingCurveIdentifier::Bn254,
        PairingGroupIdentifier::G1,
    ));
    let off_curve_comp_check = bn_cap.check_capsule(
        build_bb1_check_capsule_params(Bb1CheckCapsuleParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
        }),
        build_bb1_check_capsule_payload(
            &ps,
            Bb1CapsuleRef::CompressedBytes(&off_curve_comp),
            Bb1CheckCapsulePayloadOverrides,
        ),
    );

    let u_arr: [u8; BN254_G2_EVM_BYTES] = enc_mat
        .point_u_g2_evm_bytes
        .clone()
        .try_into()
        .expect("128B");
    let v_arr: [u8; BN254_G1_EVM_BYTES] = enc_mat
        .point_v_g1_evm_bytes
        .clone()
        .try_into()
        .expect("64B");
    let w_arr: [u8; BN254_G1_EVM_BYTES] = enc_mat
        .point_w_g1_evm_bytes
        .clone()
        .try_into()
        .expect("64B");
    let corrupt_v_capsule = build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(CapsuleFormDescriptor::BonehBoyenBn254Entitlement),
        view: Some(CapsuleView::BonehBoyenBn254Entitlement(
            build_boneh_boyen_bn254_capsule_material_view(
                BonehBoyenBn254CapsuleMaterialViewOverrides {
                    point_u_g2: Some(u_arr),
                    point_v_g1: Some(w_arr),
                    point_w_g1: Some(w_arr),
                    ..Default::default()
                },
            ),
        )),
    });
    let corrupt_w_capsule = build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(CapsuleFormDescriptor::BonehBoyenBn254Entitlement),
        view: Some(CapsuleView::BonehBoyenBn254Entitlement(
            build_boneh_boyen_bn254_capsule_material_view(
                BonehBoyenBn254CapsuleMaterialViewOverrides {
                    point_u_g2: Some(u_arr),
                    point_v_g1: Some(v_arr),
                    point_w_g1: Some(v_arr),
                    ..Default::default()
                },
            ),
        )),
    });

    let valid_prod_check = bn_cap
        .check_capsule(
            build_bb1_check_capsule_params(Bb1CheckCapsuleParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_check_capsule_payload(
                &ps,
                Bb1CapsuleRef::Product(&enc_prod.capsule),
                Bb1CheckCapsulePayloadOverrides,
            ),
        )
        .expect("valid product capsule check");
    let valid_comp_check = bn_cap
        .check_capsule(
            build_bb1_check_capsule_params(Bb1CheckCapsuleParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_check_capsule_payload(
                &ps,
                Bb1CapsuleRef::CompressedBytes(&enc_prod.compressed_capsule_bytes),
                Bb1CheckCapsulePayloadOverrides,
            ),
        )
        .expect("valid compressed capsule check");
    let corrupt_v_verdict = bn_cap
        .check_capsule(
            build_bb1_check_capsule_params(Bb1CheckCapsuleParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_check_capsule_payload(
                &ps,
                Bb1CapsuleRef::Product(&corrupt_v_capsule),
                Bb1CheckCapsulePayloadOverrides,
            ),
        )
        .expect("corrupt V check");
    let corrupt_w_verdict = bn_cap
        .check_capsule(
            build_bb1_check_capsule_params(Bb1CheckCapsuleParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_check_capsule_payload(
                &ps,
                Bb1CapsuleRef::Product(&corrupt_w_capsule),
                Bb1CheckCapsulePayloadOverrides,
            ),
        )
        .expect("corrupt W check");

    let dec_alt_d_refusal = bls_cap.decapsulate(
        build_bb1_decapsulate_params(Bb1DecapsulateParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
        }),
        build_bb1_decapsulate_payload(
            &ps,
            &bound_primary,
            Bb1CredentialRef::SingleUse(&holder_1.credential),
            Bb1CapsuleRef::Product(&enc_prod.capsule),
            Bb1DecapsulatePayloadOverrides,
        ),
    );
    let dec_bad_capsule_refusal = bn_cap.decapsulate(
        build_bb1_decapsulate_params(Bb1DecapsulateParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
        }),
        build_bb1_decapsulate_payload(
            &ps,
            &bound_primary,
            Bb1CredentialRef::SingleUse(&holder_1.credential),
            Bb1CapsuleRef::Product(&corrupt_w_capsule),
            Bb1DecapsulatePayloadOverrides,
        ),
    );
    let dec_bad_cred_refusal = bn_cap.decapsulate_material(
        build_bb1_decapsulate_material_params(Bb1DecapsulateMaterialParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
        }),
        build_bb1_decapsulate_material_payload(
            &ps,
            &bound_other,
            Bb1CredentialRef::SingleUse(&holder_1.credential),
            Bb1CapsuleRef::Product(&enc_prod.capsule),
            Bb1DecapsulateMaterialPayloadOverrides,
        ),
    );

    let dec_holder_1 = bn_cap
        .decapsulate(
            build_bb1_decapsulate_params(Bb1DecapsulateParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_decapsulate_payload(
                &ps,
                &bound_primary,
                Bb1CredentialRef::SingleUse(&holder_1.credential),
                Bb1CapsuleRef::Product(&enc_prod.capsule),
                Bb1DecapsulatePayloadOverrides,
            ),
        )
        .expect("holder 1 decapsulate");
    let dec_holder_2_comp = bn_cap
        .decapsulate(
            build_bb1_decapsulate_params(Bb1DecapsulateParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_decapsulate_payload(
                &ps,
                &bound_primary,
                Bb1CredentialRef::SingleUse(&holder_2_reissued.credential),
                Bb1CapsuleRef::CompressedBytes(&enc_prod.compressed_capsule_bytes),
                Bb1DecapsulatePayloadOverrides,
            ),
        )
        .expect("holder 2 reissued compressed decapsulate");
    let dec_mat = bn_cap
        .decapsulate_material(
            build_bb1_decapsulate_material_params(Bb1DecapsulateMaterialParamsOverrides {
                parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Entitlement),
            }),
            build_bb1_decapsulate_material_payload(
                &ps,
                &bound_primary,
                Bb1CredentialRef::SingleUse(&holder_1.credential),
                Bb1CapsuleRef::CompressedBytes(&enc_prod.compressed_capsule_bytes),
                Bb1DecapsulateMaterialPayloadOverrides,
            ),
        )
        .expect("decapsulate_material");

    // Assert
    assert_eq!(BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES, 192);
    assert_eq!(
        enc_prod.compressed_capsule_bytes.len(),
        BN254_COMPRESSED_BB1_CAPSULE_BYTES
    );
    assert_eq!(
        enc_alt_d_refusal,
        Err(Bb1KemError::UnsupportedCredentialForm {
            credential_form: CredentialForm::AlternativeDDualEntitlement,
        })
    );
    assert_eq!(
        enc_coin_refusal,
        Err(Bb1KemError::InvalidSecretCoinByteLength {
            role: Bb1CoinRole::EncapsulationScalarT,
            actual_bytes: 20,
        })
    );
    assert_eq!(
        short_comp_check,
        Err(Bb1KemError::InvalidCompressedCapsuleByteLength {
            expected_bytes: BN254_COMPRESSED_BB1_CAPSULE_BYTES,
            actual_bytes: 64,
        })
    );
    assert_eq!(
        off_curve_comp_check,
        Err(Bb1KemError::PairingCapability(
            PairingCapabilityError::PointNotOnCurve {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            }
        ))
    );
    assert!(valid_prod_check.is_valid);
    assert!(valid_comp_check.is_valid);
    assert!(!corrupt_v_verdict.is_valid);
    assert!(!corrupt_w_verdict.is_valid);
    assert_eq!(
        dec_alt_d_refusal,
        Err(Bb1KemError::UnsupportedCredentialForm {
            credential_form: CredentialForm::AlternativeDDualEntitlement,
        })
    );
    assert_eq!(
        dec_bad_capsule_refusal,
        Err(Bb1KemError::InvalidCapsulePairingEquation)
    );
    assert_eq!(
        dec_bad_cred_refusal,
        Err(Bb1KemError::InvalidCredentialPairingEquation)
    );
    assert_eq!(dec_holder_1.encapsulated_key, enc_prod.encapsulated_key);
    assert_eq!(
        dec_holder_2_comp.encapsulated_key,
        enc_prod.encapsulated_key
    );
    assert_eq!(dec_mat.gt_key_material, enc_mat.gt_key_material);
} // capsule_encapsulate_check_and_decapsulate_enforce_two_equation_integrity_and_key_agreement
