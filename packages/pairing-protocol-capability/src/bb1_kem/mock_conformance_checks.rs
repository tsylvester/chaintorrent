//! Shared fixture builders and per-check verification helpers for [`super::run_bb1_kem_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashToScalarAlgorithmId, IHashToScalarCapability,
};
use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES, BN254_G2_EVM_BYTES,
    DeclarationParams, DeclarationPayload, IPairingCapability, PairingCurveIdentifier,
    SCALAR_CANONICAL_BYTES,
};
use protocol_products::capsule_and_key_forms::{
    BonehBoyenBls12_381CapsuleMaterialViewOverrides, BonehBoyenBn254CapsuleMaterialViewOverrides,
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParamsOverrides, CapsuleView,
    build_boneh_boyen_bls12_381_capsule_material_view,
    build_boneh_boyen_bn254_capsule_material_view, build_capsule_product,
};
use protocol_products::credential_forms::{
    BonehBoyenBls12_381ParameterSetMaterialViewOverrides,
    BonehBoyenBn254ParameterSetMaterialViewOverrides, CredentialForm, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    ParameterSetProductReceiptParams, ParameterSetView, SingleUseCredentialProduct,
    build_boneh_boyen_bls12_381_parameter_set_material_view,
    build_boneh_boyen_bn254_parameter_set_material_view, build_parameter_set_product,
};

use super::interface::{
    Bb1KemCapability, Bb1KemCapabilityConstructorParams, Bb1KemConformanceCheck,
    Bb1KemConformanceError, Bb1KemConformanceParams, Bb1KemError, Bb1ReissuePurpose,
    InternalConformanceUnitReturn,
};
use super::interface_capability::{
    Bb1CheckCapsuleParams, Bb1CheckCapsulePayload, Bb1CheckCredentialParams,
    Bb1CheckCredentialPayload, Bb1DecapsulateParams, Bb1DecapsulatePayload, Bb1DeclarationParams,
    Bb1DeclarationPayload, Bb1HashAlgorithmParams, Bb1HashAlgorithmPayload, Bb1ReissueParams,
    Bb1ReissuePayload, Bb1SetupParams, Bb1SetupPayload, IBb1KemCapability,
};
use super::interface_types::{
    Bb1BoundIdentity, Bb1CapsuleRef, Bb1CredentialRef, Bb1EncapsulatedMaterial,
    Bb1PublicGeneratorsPayload, Bb1SetupSuccessReturn,
};
use super::mock_conformance_proxy::{AlgorithmOnlyHash, DeclarationOnlyPairing};

pub(super) fn conformance_violation(
    failed_check: Bb1KemConformanceCheck,
    curve: PairingCurveIdentifier,
    detail: impl Into<String>,
) -> Bb1KemConformanceError {
    Bb1KemConformanceError {
        failed_check,
        curve,
        detail: detail.into(),
    }
}

pub(super) fn seed_coin(fill_byte: u8) -> SecretWrapper {
    let mut secret_bytes = vec![fill_byte; SCALAR_CANONICAL_BYTES];
    if let Some(first) = secret_bytes.first_mut() {
        *first = 0;
    }
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(secret_bytes),
    })
}

pub(super) struct CurveSuiteForms {
    pub(super) asset_credential_form: CredentialForm,
    pub(super) asset_param_form: ParameterSetFormDescriptor,
    pub(super) entitlement_credential_form: CredentialForm,
    pub(super) entitlement_param_form: ParameterSetFormDescriptor,
    pub(super) other_curve_credential_form: CredentialForm,
}

pub(super) const fn curve_forms(curve: PairingCurveIdentifier) -> CurveSuiteForms {
    match curve {
        PairingCurveIdentifier::Bn254 => CurveSuiteForms {
            asset_credential_form: CredentialForm::BonehBoyenBn254Asset,
            asset_param_form: ParameterSetFormDescriptor::BonehBoyenBn254Asset,
            entitlement_credential_form: CredentialForm::BonehBoyenBn254Entitlement,
            entitlement_param_form: ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
            other_curve_credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        },
        PairingCurveIdentifier::Bls12_381 => CurveSuiteForms {
            asset_credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            asset_param_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
            entitlement_credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
            entitlement_param_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
            other_curve_credential_form: CredentialForm::BonehBoyenBn254Asset,
        },
    }
}

pub(super) fn assemble_parameter_set_product<G1, G2>(
    form: ParameterSetFormDescriptor,
    setup: &Bb1SetupSuccessReturn<G1, G2>,
    override_u0_evm: Option<&[u8]>,
) -> ParameterSetProduct {
    let u0_slice = override_u0_evm.unwrap_or(&setup.u0_evm_bytes);
    let view = match form {
        ParameterSetFormDescriptor::BonehBoyenBn254Asset
        | ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => {
            let material = build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    g1: Some(
                        <[u8; BN254_G1_EVM_BYTES]>::try_from(setup.g1_evm_bytes.as_slice())
                            .expect("64B BN254 G1"),
                    ),
                    u0: Some(<[u8; BN254_G1_EVM_BYTES]>::try_from(u0_slice).expect("64B BN254 u0")),
                    u1: Some(
                        <[u8; BN254_G1_EVM_BYTES]>::try_from(setup.u1_evm_bytes.as_slice())
                            .expect("64B BN254 u1"),
                    ),
                    g2: Some(
                        <[u8; BN254_G2_EVM_BYTES]>::try_from(setup.g2_evm_bytes.as_slice())
                            .expect("128B BN254 g2"),
                    ),
                    hpub: Some(
                        <[u8; BN254_G2_EVM_BYTES]>::try_from(setup.hpub_evm_bytes.as_slice())
                            .expect("128B BN254 hpub"),
                    ),
                    ..Default::default()
                },
            );
            if form == ParameterSetFormDescriptor::BonehBoyenBn254Asset {
                ParameterSetView::BonehBoyenBn254Asset(material)
            } else {
                ParameterSetView::BonehBoyenBn254Entitlement(material)
            }
        }
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
        | ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => {
            let material = build_boneh_boyen_bls12_381_parameter_set_material_view(
                BonehBoyenBls12_381ParameterSetMaterialViewOverrides {
                    g1: Some(
                        <[u8; BLS12_381_G1_EVM_BYTES]>::try_from(setup.g1_evm_bytes.as_slice())
                            .expect("128B BLS12-381 G1"),
                    ),
                    u0: Some(
                        <[u8; BLS12_381_G1_EVM_BYTES]>::try_from(u0_slice)
                            .expect("128B BLS12-381 u0"),
                    ),
                    u1: Some(
                        <[u8; BLS12_381_G1_EVM_BYTES]>::try_from(setup.u1_evm_bytes.as_slice())
                            .expect("128B BLS12-381 u1"),
                    ),
                    g2: Some(
                        <[u8; BLS12_381_G2_EVM_BYTES]>::try_from(setup.g2_evm_bytes.as_slice())
                            .expect("256B BLS12-381 g2"),
                    ),
                    hpub: Some(
                        <[u8; BLS12_381_G2_EVM_BYTES]>::try_from(setup.hpub_evm_bytes.as_slice())
                            .expect("256B BLS12-381 hpub"),
                    ),
                    ..Default::default()
                },
            );
            if form == ParameterSetFormDescriptor::BonehBoyenBls12_381Asset {
                ParameterSetView::BonehBoyenBls12_381Asset(material)
            } else {
                ParameterSetView::BonehBoyenBls12_381Entitlement(material)
            }
        }
        ParameterSetFormDescriptor::C12MpCat5Asset
        | ParameterSetFormDescriptor::C12MpCat3Asset
        | ParameterSetFormDescriptor::AlternativeDDualEntitlement => {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            })
            .decode_receipt(ParameterSetProductReceiptParams {
                accepted_form: form,
            })
            .expect("default parameter set view")
        }
    };
    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

fn assemble_corrupt_v_capsule(
    curve: PairingCurveIdentifier,
    entitlement_param_form: ParameterSetFormDescriptor,
    parameter_set: &ParameterSetProduct,
    u_evm: &[u8],
    w_evm: &[u8],
) -> CapsuleProduct {
    let ps_view = parameter_set
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: entitlement_param_form,
        })
        .expect("parameter set decodes");
    let digest = ps_view.parameter_set_digest().clone();
    let (form_descriptor, view) = match curve {
        PairingCurveIdentifier::Bn254 => {
            let u_arr = <[u8; BN254_G2_EVM_BYTES]>::try_from(u_evm).expect("128B BN254 U");
            let w_arr = <[u8; BN254_G1_EVM_BYTES]>::try_from(w_evm).expect("64B BN254 W");
            (
                CapsuleFormDescriptor::BonehBoyenBn254Entitlement,
                CapsuleView::BonehBoyenBn254Entitlement(
                    build_boneh_boyen_bn254_capsule_material_view(
                        BonehBoyenBn254CapsuleMaterialViewOverrides {
                            parameter_set_digest: Some(digest),
                            point_u_g2: Some(u_arr),
                            point_v_g1: Some(w_arr),
                            point_w_g1: Some(w_arr),
                        },
                    ),
                ),
            )
        }
        PairingCurveIdentifier::Bls12_381 => {
            let u_arr = <[u8; BLS12_381_G2_EVM_BYTES]>::try_from(u_evm).expect("256B BLS12-381 U");
            let w_arr = <[u8; BLS12_381_G1_EVM_BYTES]>::try_from(w_evm).expect("128B BLS12-381 W");
            (
                CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement,
                CapsuleView::BonehBoyenBls12_381Entitlement(
                    build_boneh_boyen_bls12_381_capsule_material_view(
                        BonehBoyenBls12_381CapsuleMaterialViewOverrides {
                            parameter_set_digest: Some(digest),
                            point_u_g2: Some(u_arr),
                            point_v_g1: Some(w_arr),
                            point_w_g1: Some(w_arr),
                        },
                    ),
                ),
            )
        }
    };
    build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn verify_collaborator_admission_and_gating<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    cap: &Bb1KemCapability<P, H>,
    params: Bb1KemConformanceParams,
) -> InternalConformanceUnitReturn {
    let check = Bb1KemConformanceCheck::CollaboratorAdmissionAndCurveGating;
    let curve = params.expected_curve;
    let live_decl = cap
        .pairing
        .declaration(DeclarationParams, DeclarationPayload);
    let live_hash = cap
        .scalar_hash
        .algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
    if cap.pairing_declaration(Bb1DeclarationParams, Bb1DeclarationPayload) != live_decl
        || cap.hash_algorithm_id(Bb1HashAlgorithmParams, Bb1HashAlgorithmPayload) != live_hash
    {
        return Err(conformance_violation(
            check,
            curve,
            "capability metadata projections disagreed with underlying collaborators",
        ));
    }
    if Bb1KemCapability::try_new(Bb1KemCapabilityConstructorParams {
        expected_curve: params.expected_curve,
        expected_hash_algorithm: params.expected_hash_algorithm,
        pairing: DeclarationOnlyPairing {
            declaration: live_decl,
        },
        scalar_hash: AlgorithmOnlyHash {
            algorithm: live_hash,
        },
    })
    .is_err()
    {
        return Err(conformance_violation(
            check,
            curve,
            "Bb1KemCapability::try_new rejected expected_curve or expected_hash_algorithm",
        ));
    }
    let other_curve = match curve {
        PairingCurveIdentifier::Bn254 => PairingCurveIdentifier::Bls12_381,
        PairingCurveIdentifier::Bls12_381 => PairingCurveIdentifier::Bn254,
    };
    let other_hash = match params.expected_hash_algorithm {
        HashToScalarAlgorithmId::Keccak256 => HashToScalarAlgorithmId::CShake256Wide,
        HashToScalarAlgorithmId::CShake256Wide => HashToScalarAlgorithmId::Keccak256,
    };
    if !matches!(
        Bb1KemCapability::try_new(Bb1KemCapabilityConstructorParams {
            expected_curve: other_curve,
            expected_hash_algorithm: params.expected_hash_algorithm,
            pairing: DeclarationOnlyPairing {
                declaration: live_decl,
            },
            scalar_hash: AlgorithmOnlyHash {
                algorithm: live_hash,
            },
        }),
        Err(Bb1KemError::PairingCapability(_))
    ) {
        return Err(conformance_violation(
            check,
            curve,
            "Bb1KemCapability::try_new failed to refuse mismatched expected_curve",
        ));
    }
    if !matches!(
        Bb1KemCapability::try_new(Bb1KemCapabilityConstructorParams {
            expected_curve: curve,
            expected_hash_algorithm: other_hash,
            pairing: DeclarationOnlyPairing {
                declaration: live_decl,
            },
            scalar_hash: AlgorithmOnlyHash {
                algorithm: live_hash,
            },
        }),
        Err(Bb1KemError::CollaboratorHashAlgorithmMismatch { .. })
    ) {
        return Err(conformance_violation(
            check,
            curve,
            "Bb1KemCapability::try_new failed to refuse mismatched expected_hash_algorithm",
        ));
    }
    let coin = seed_coin(0x11);
    let forms = curve_forms(curve);
    let pure_lattice_refusal = cap.setup(
        Bb1SetupParams {
            credential_form: CredentialForm::C12MpCat5Asset,
        },
        Bb1SetupPayload {
            master_scalar_coin: &coin,
            public_generators: Bb1PublicGeneratorsPayload::FromSecretCoins {
                u0_coin: &coin,
                u1_coin: &coin,
            },
        },
    );
    let cross_curve_refusal = cap.setup(
        Bb1SetupParams {
            credential_form: forms.other_curve_credential_form,
        },
        Bb1SetupPayload {
            master_scalar_coin: &coin,
            public_generators: Bb1PublicGeneratorsPayload::FromSecretCoins {
                u0_coin: &coin,
                u1_coin: &coin,
            },
        },
    );
    if !matches!(
        pure_lattice_refusal,
        Err(Bb1KemError::UnsupportedCredentialForm { .. })
    ) || !matches!(
        cross_curve_refusal,
        Err(Bb1KemError::CredentialFormCurveMismatch { .. })
    ) {
        return Err(conformance_violation(
            check,
            curve,
            "setup failed pure-lattice or cross-curve gating",
        ));
    }
    Ok(())
}

pub(super) struct NonConvertibilityContext<'a, S, G1> {
    pub(super) curve: PairingCurveIdentifier,
    pub(super) entitlement_param_form: ParameterSetFormDescriptor,
    pub(super) ent_ps: &'a ParameterSetProduct,
    pub(super) bound_ent_primary: &'a Bb1BoundIdentity<S, G1>,
    pub(super) bound_ent_secondary: &'a Bb1BoundIdentity<S, G1>,
    pub(super) enc_mat: &'a Bb1EncapsulatedMaterial,
    pub(super) coin_grant: &'a SecretWrapper,
}

pub(super) fn verify_non_convertibility_and_capsule_rejection<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    cap: &Bb1KemCapability<P, H>,
    ctx: &NonConvertibilityContext<'_, P::Scalar, P::G1Element>,
    recovered_ent_cred: SingleUseCredentialProduct,
) -> InternalConformanceUnitReturn {
    let check_nonconv =
        Bb1KemConformanceCheck::CrossEntitlementNonConvertibilityAndCapsuleRejection;
    let curve = ctx.curve;
    let cross_cred_verdict = cap
        .check_credential(
            Bb1CheckCredentialParams {
                parameter_set_form: ctx.entitlement_param_form,
            },
            Bb1CheckCredentialPayload {
                parameter_set: ctx.ent_ps,
                bound_identity: ctx.bound_ent_secondary,
                credential: Bb1CredentialRef::SingleUse(&recovered_ent_cred),
            },
        )
        .map_err(|e| conformance_violation(check_nonconv, curve, e.to_string()))?;
    if cross_cred_verdict.is_valid {
        return Err(conformance_violation(
            check_nonconv,
            curve,
            "check_credential accepted credential under a different entitlement",
        ));
    }
    let cross_reissue = cap.reissue(
        Bb1ReissueParams {
            parameter_set_form: ctx.entitlement_param_form,
            purpose: Bb1ReissuePurpose::SaleTransfer,
        },
        Bb1ReissuePayload {
            parameter_set: ctx.ent_ps,
            bound_identity: ctx.bound_ent_secondary,
            credential: recovered_ent_cred,
            rerandomization_coin_s: ctx.coin_grant,
        },
    );
    let recovered_ent_cred_2 = match cross_reissue {
        Err(err) if err.reason() == &Bb1KemError::InvalidCredentialPairingEquation => {
            err.into_unconsumed_credential()
        }
        Ok(_) | Err(_) => {
            return Err(conformance_violation(
                check_nonconv,
                curve,
                "cross-entitlement reissue failed to reject with InvalidCredentialPairingEquation",
            ));
        }
    };
    let corrupt_capsule = assemble_corrupt_v_capsule(
        curve,
        ctx.entitlement_param_form,
        ctx.ent_ps,
        &ctx.enc_mat.point_u_g2_evm_bytes,
        &ctx.enc_mat.point_w_g1_evm_bytes,
    );
    let corrupt_cap_verdict = cap
        .check_capsule(
            Bb1CheckCapsuleParams {
                parameter_set_form: ctx.entitlement_param_form,
            },
            Bb1CheckCapsulePayload {
                parameter_set: ctx.ent_ps,
                capsule: Bb1CapsuleRef::Product(&corrupt_capsule),
            },
        )
        .map_err(|e| conformance_violation(check_nonconv, curve, e.to_string()))?;
    if corrupt_cap_verdict.is_valid {
        return Err(conformance_violation(
            check_nonconv,
            curve,
            "check_capsule accepted V-corrupted capsule",
        ));
    }
    if cap.decapsulate(
        Bb1DecapsulateParams {
            parameter_set_form: ctx.entitlement_param_form,
        },
        Bb1DecapsulatePayload {
            parameter_set: ctx.ent_ps,
            bound_identity: ctx.bound_ent_primary,
            credential: Bb1CredentialRef::SingleUse(&recovered_ent_cred_2),
            capsule: Bb1CapsuleRef::Product(&corrupt_capsule),
        },
    ) != Err(Bb1KemError::InvalidCapsulePairingEquation)
    {
        return Err(conformance_violation(
            check_nonconv,
            curve,
            "decapsulate failed to reject V-corrupted capsule with InvalidCapsulePairingEquation",
        ));
    }
    Ok(())
}
