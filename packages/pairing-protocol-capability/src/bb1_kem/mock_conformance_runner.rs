//! Reusable four-slot Boneh–Boyen `CR-08` and `CD-08` capability conformance runner [`run_bb1_kem_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeSecretScalarPayload, EncodePointParams, GroupInspectPayload,
    GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload,
    IPairingCapability, PairingProductParams, PairingProductPayload, PairingTerm, ScalarZeroPolicy,
    SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::{
    IdentityScope, IssuanceSecretFormDescriptor, IssuanceSecretProductReceiptParams,
};

use super::interface::{
    Bb1KemConformanceCheck, Bb1KemConformanceDeps, Bb1KemConformanceParams,
    Bb1KemConformancePayload, Bb1KemConformanceReturn, Bb1KemConformanceSuccessReturn, Bb1KemError,
    Bb1ReissuePurpose,
};
use super::interface_capability::{
    Bb1BindIdentityParams, Bb1BindIdentityPayload, Bb1DecapsulateParams, Bb1DecapsulatePayload,
    Bb1DecodeParameterSetParams, Bb1DecodeParameterSetPayload, Bb1EncapsulateMaterialParams,
    Bb1EncapsulateMaterialPayload, Bb1EncapsulateParams, Bb1EncapsulatePayload, Bb1IssueParams,
    Bb1IssuePayload, Bb1ReissueParams, Bb1ReissuePayload, Bb1SealIssuanceSecretParams,
    Bb1SealIssuanceSecretPayload, Bb1SetupParams, Bb1SetupPayload, IBb1KemCapability,
};
use super::interface_types::{
    Bb1BoundIdentity, Bb1CapsuleRef, Bb1CredentialRef, Bb1IdentityTarget,
    Bb1PublicGeneratorsPayload,
};
use super::mock_conformance_checks::{
    NonConvertibilityContext, assemble_parameter_set_product, conformance_violation, curve_forms,
    seed_coin, verify_collaborator_admission_and_gating,
    verify_non_convertibility_and_capsule_rejection,
};

/// Executes the reusable Boneh–Boyen `CR-08` and `CD-08` conformance suite over `deps.capability`.
pub fn run_bb1_kem_conformance<P: IPairingCapability, H: IHashToScalarCapability + 'static>(
    deps: &Bb1KemConformanceDeps<P, H>,
    params: Bb1KemConformanceParams,
    payload: Bb1KemConformancePayload,
) -> Bb1KemConformanceReturn {
    let cap = &deps.capability;
    let curve = params.expected_curve;
    let forms = curve_forms(curve);

    verify_collaborator_admission_and_gating(cap, params)?;

    let check_setup = Bb1KemConformanceCheck::SetupAndIssuanceSecretSealing;
    let coin_alpha = seed_coin(0x21);
    let coin_u0 = seed_coin(0x22);
    let coin_u1 = seed_coin(0x23);
    let asset_setup = cap
        .setup(
            Bb1SetupParams {
                credential_form: forms.asset_credential_form,
            },
            Bb1SetupPayload {
                master_scalar_coin: &coin_alpha,
                public_generators: Bb1PublicGeneratorsPayload::FromSecretCoins {
                    u0_coin: &coin_u0,
                    u1_coin: &coin_u1,
                },
            },
        )
        .map_err(|e| conformance_violation(check_setup, curve, e.to_string()))?;
    let precomp_setup = cap
        .setup(
            Bb1SetupParams {
                credential_form: forms.entitlement_credential_form,
            },
            Bb1SetupPayload {
                master_scalar_coin: &coin_alpha,
                public_generators: Bb1PublicGeneratorsPayload::PrecomputedPoints {
                    u0_evm_bytes: &asset_setup.u0_evm_bytes,
                    u1_evm_bytes: &asset_setup.u1_evm_bytes,
                },
            },
        )
        .map_err(|e| conformance_violation(check_setup, curve, e.to_string()))?;
    if precomp_setup.u0 != asset_setup.u0
        || precomp_setup.u1 != asset_setup.u1
        || precomp_setup.hpub != asset_setup.hpub
    {
        return Err(conformance_violation(
            check_setup,
            curve,
            "precomputed setup diverged from coin-derived setup",
        ));
    }
    let alpha_scalar = cap
        .pairing
        .decode_secret_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeSecretScalarPayload {
                secret: &asset_setup.master_scalar_alpha,
            },
        )
        .map_err(|e| conformance_violation(check_setup, curve, e.to_string()))?;
    let g1_to_alpha = cap.pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &asset_setup.g1,
            scalar: &alpha_scalar,
        },
    );
    let neg_g1 = cap.pairing.g1_neg(
        GroupUnaryParams,
        GroupUnaryPayload {
            element: &asset_setup.g1,
        },
    );
    let hpub_consistent = cap
        .pairing
        .pairing_product_is_one(
            PairingProductParams,
            PairingProductPayload {
                terms: &[
                    PairingTerm {
                        g1: g1_to_alpha,
                        g2: asset_setup.g2.clone(),
                    },
                    PairingTerm {
                        g1: neg_g1,
                        g2: asset_setup.hpub.clone(),
                    },
                ],
            },
        )
        .map_err(|e| conformance_violation(check_setup, curve, e.to_string()))?;
    if !hpub_consistent {
        return Err(conformance_violation(
            check_setup,
            curve,
            "setup hpub failed bilinear consistency e(g1^alpha, g2) * e(-g1, hpub) == 1_GT",
        ));
    }
    let asset_ps = assemble_parameter_set_product(forms.asset_param_form, &asset_setup, None);
    let ent_ps = assemble_parameter_set_product(forms.entitlement_param_form, &precomp_setup, None);
    let decoded_asset = cap
        .decode_parameter_set(
            Bb1DecodeParameterSetParams {
                accepted_form: forms.asset_param_form,
            },
            Bb1DecodeParameterSetPayload {
                parameter_set: &asset_ps,
            },
        )
        .map_err(|e| conformance_violation(check_setup, curve, e.to_string()))?;
    let asset_sealed = cap
        .seal_issuance_secret(
            Bb1SealIssuanceSecretParams {
                parameter_set_form: forms.asset_param_form,
            },
            Bb1SealIssuanceSecretPayload {
                parameter_set: &asset_ps,
                master_scalar_alpha: &asset_setup.master_scalar_alpha,
            },
        )
        .map_err(|e| conformance_violation(check_setup, curve, e.to_string()))?;
    asset_sealed
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: IssuanceSecretFormDescriptor::from_credential_form(
                forms.asset_credential_form,
            ),
        })
        .map_err(|e| conformance_violation(check_setup, curve, e.to_string()))?;

    let check_id = Bb1KemConformanceCheck::IdentityScopeBindingAndIdentityPointRejection;
    let bound_asset: Bb1BoundIdentity<P::Scalar, P::G1Element> = cap
        .bind_identity(
            Bb1BindIdentityParams {
                parameter_set_form: forms.asset_param_form,
            },
            Bb1BindIdentityPayload {
                parameter_set: &asset_ps,
                target: Bb1IdentityTarget::Asset {
                    asset_id_bytes: &payload.primary_asset_id,
                },
            },
        )
        .map_err(|e| conformance_violation(check_id, curve, e.to_string()))?;
    let bound_ent_primary = cap
        .bind_identity(
            Bb1BindIdentityParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1BindIdentityPayload {
                parameter_set: &ent_ps,
                target: Bb1IdentityTarget::Entitlement {
                    asset_id_bytes: &payload.primary_asset_id,
                    entitlement_id_bytes: &payload.primary_entitlement_id,
                },
            },
        )
        .map_err(|e| conformance_violation(check_id, curve, e.to_string()))?;
    let bound_ent_secondary = cap
        .bind_identity(
            Bb1BindIdentityParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1BindIdentityPayload {
                parameter_set: &ent_ps,
                target: Bb1IdentityTarget::Entitlement {
                    asset_id_bytes: &payload.primary_asset_id,
                    entitlement_id_bytes: &payload.secondary_entitlement_id,
                },
            },
        )
        .map_err(|e| conformance_violation(check_id, curve, e.to_string()))?;
    if bound_asset.identity_scalar_i == bound_ent_primary.identity_scalar_i
        || bound_ent_primary.identity_scalar_i == bound_ent_secondary.identity_scalar_i
    {
        return Err(conformance_violation(
            check_id,
            curve,
            "identity scalar domain separation collapsed distinct scopes or entitlements",
        ));
    }
    let u1_to_i = cap.pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &decoded_asset.u1,
            scalar: &bound_asset.identity_scalar_i,
        },
    );
    let neg_u1_to_i = cap
        .pairing
        .g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &u1_to_i });
    let neg_u0_evm = cap
        .pairing
        .encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &neg_u1_to_i,
            },
        )
        .bytes;
    let degenerate_ps =
        assemble_parameter_set_product(forms.asset_param_form, &asset_setup, Some(&neg_u0_evm));
    if !matches!(
        cap.bind_identity(
            Bb1BindIdentityParams {
                parameter_set_form: forms.asset_param_form,
            },
            Bb1BindIdentityPayload {
                parameter_set: &degenerate_ps,
                target: Bb1IdentityTarget::Asset {
                    asset_id_bytes: &payload.primary_asset_id,
                },
            },
        ),
        Err(Bb1KemError::IdentityTargetPointIsIdentity)
    ) {
        return Err(conformance_violation(
            check_id,
            curve,
            "synthetic u0 = -(u1^I) failed to reject IdentityTargetPointIsIdentity",
        ));
    }

    let check_agree = Bb1KemConformanceCheck::CrossHolderEncapsulationAgreement;
    let ent_secret_1 = cap
        .seal_issuance_secret(
            Bb1SealIssuanceSecretParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1SealIssuanceSecretPayload {
                parameter_set: &ent_ps,
                master_scalar_alpha: &precomp_setup.master_scalar_alpha,
            },
        )
        .map_err(|e| conformance_violation(check_agree, curve, e.to_string()))?;
    let ent_secret_2 = cap
        .seal_issuance_secret(
            Bb1SealIssuanceSecretParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1SealIssuanceSecretPayload {
                parameter_set: &ent_ps,
                master_scalar_alpha: &precomp_setup.master_scalar_alpha,
            },
        )
        .map_err(|e| conformance_violation(check_agree, curve, e.to_string()))?;
    let coin_r1 = seed_coin(0x31);
    let coin_r2 = seed_coin(0x32);
    let holder_1 = cap
        .issue(
            Bb1IssueParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1IssuePayload {
                parameter_set: &ent_ps,
                bound_identity: &bound_ent_primary,
                issuance_secret: ent_secret_1,
                issuance_coin_r: &coin_r1,
            },
        )
        .map_err(|e| conformance_violation(check_agree, curve, e.to_string()))?;
    let holder_2 = cap
        .issue(
            Bb1IssueParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1IssuePayload {
                parameter_set: &ent_ps,
                bound_identity: &bound_ent_primary,
                issuance_secret: ent_secret_2,
                issuance_coin_r: &coin_r2,
            },
        )
        .map_err(|e| conformance_violation(check_agree, curve, e.to_string()))?;
    let coin_t = seed_coin(0x33);
    let enc_mat = cap
        .encapsulate_material(
            Bb1EncapsulateMaterialParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1EncapsulateMaterialPayload {
                parameter_set: &ent_ps,
                encapsulation_coin_t: &coin_t,
            },
        )
        .map_err(|e| conformance_violation(check_agree, curve, e.to_string()))?;
    let enc = cap
        .encapsulate(
            Bb1EncapsulateParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1EncapsulatePayload {
                parameter_set: &ent_ps,
                encapsulation_coin_t: &coin_t,
            },
        )
        .map_err(|e| conformance_violation(check_agree, curve, e.to_string()))?;
    let dec_1 = cap
        .decapsulate(
            Bb1DecapsulateParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1DecapsulatePayload {
                parameter_set: &ent_ps,
                bound_identity: &bound_ent_primary,
                credential: Bb1CredentialRef::SingleUse(&holder_1.credential),
                capsule: Bb1CapsuleRef::Product(&enc.capsule),
            },
        )
        .map_err(|e| conformance_violation(check_agree, curve, e.to_string()))?;
    let dec_2 = cap
        .decapsulate(
            Bb1DecapsulateParams {
                parameter_set_form: forms.entitlement_param_form,
            },
            Bb1DecapsulatePayload {
                parameter_set: &ent_ps,
                bound_identity: &bound_ent_primary,
                credential: Bb1CredentialRef::SingleUse(&holder_2.credential),
                capsule: Bb1CapsuleRef::CompressedBytes(&enc.compressed_capsule_bytes),
            },
        )
        .map_err(|e| conformance_violation(check_agree, curve, e.to_string()))?;
    if dec_1.encapsulated_key != enc.encapsulated_key
        || dec_2.encapsulated_key != enc.encapsulated_key
    {
        return Err(conformance_violation(
            check_agree,
            curve,
            "cross-holder decapsulated keys disagreed with encapsulated key",
        ));
    }

    let check_hops = Bb1KemConformanceCheck::UnboundedMultiHopReissueInvariance;
    let hop_count = params.multi_hop_reissue_depth.max(1);
    let mut active_ent_cred = holder_1.credential;
    for hop in 0..hop_count {
        let fill =
            u8::try_from(hop.checked_rem(200).unwrap_or(0).saturating_add(0x40)).unwrap_or(0x41);
        let coin_s = seed_coin(fill);
        let reissued = cap
            .reissue(
                Bb1ReissueParams {
                    parameter_set_form: forms.entitlement_param_form,
                    purpose: Bb1ReissuePurpose::SaleTransfer,
                },
                Bb1ReissuePayload {
                    parameter_set: &ent_ps,
                    bound_identity: &bound_ent_primary,
                    credential: active_ent_cred,
                    rerandomization_coin_s: &coin_s,
                },
            )
            .map_err(|e| conformance_violation(check_hops, curve, e.to_string()))?;
        let dec_hop = cap
            .decapsulate(
                Bb1DecapsulateParams {
                    parameter_set_form: forms.entitlement_param_form,
                },
                Bb1DecapsulatePayload {
                    parameter_set: &ent_ps,
                    bound_identity: &bound_ent_primary,
                    credential: Bb1CredentialRef::SingleUse(&reissued.credential),
                    capsule: Bb1CapsuleRef::Product(&enc.capsule),
                },
            )
            .map_err(|e| conformance_violation(check_hops, curve, e.to_string()))?;
        if dec_hop.encapsulated_key != enc.encapsulated_key {
            return Err(conformance_violation(
                check_hops,
                curve,
                "multi-hop reissued credential decapsulated to a different key",
            ));
        }
        active_ent_cred = reissued.credential;
    }

    let check_grant = Bb1KemConformanceCheck::HolderAssistedGrantScopeEnforcement;
    let coin_grant = seed_coin(0x71);
    let ent_grant_attempt = cap.reissue(
        Bb1ReissueParams {
            parameter_set_form: forms.entitlement_param_form,
            purpose: Bb1ReissuePurpose::HolderAssistedGrant,
        },
        Bb1ReissuePayload {
            parameter_set: &ent_ps,
            bound_identity: &bound_ent_primary,
            credential: active_ent_cred,
            rerandomization_coin_s: &coin_grant,
        },
    );
    let recovered_ent_cred = match ent_grant_attempt {
        Err(err)
            if err.reason()
                == &Bb1KemError::HolderAssistedGrantRefusedForScope {
                    scope: IdentityScope::Entitlement,
                } =>
        {
            err.into_unconsumed_credential()
        }
        Ok(_) | Err(_) => {
            return Err(conformance_violation(
                check_grant,
                curve,
                "entitlement credential failed CD-08 holder-assisted grant refusal with recovery",
            ));
        }
    };
    let asset_issued = cap
        .issue(
            Bb1IssueParams {
                parameter_set_form: forms.asset_param_form,
            },
            Bb1IssuePayload {
                parameter_set: &asset_ps,
                bound_identity: &bound_asset,
                issuance_secret: asset_sealed,
                issuance_coin_r: &coin_r1,
            },
        )
        .map_err(|e| conformance_violation(check_grant, curve, e.to_string()))?;
    let asset_granted = cap
        .reissue(
            Bb1ReissueParams {
                parameter_set_form: forms.asset_param_form,
                purpose: Bb1ReissuePurpose::HolderAssistedGrant,
            },
            Bb1ReissuePayload {
                parameter_set: &asset_ps,
                bound_identity: &bound_asset,
                credential: asset_issued.credential,
                rerandomization_coin_s: &coin_grant,
            },
        )
        .map_err(|e| conformance_violation(check_grant, curve, e.to_string()))?;
    if asset_granted.commit_receipt.commit_mode != SingleUseCommitMode::HolderAssistedGrantEmission
    {
        return Err(conformance_violation(
            check_grant,
            curve,
            "asset holder-assisted grant committed under unexpected commit mode",
        ));
    }

    let non_conv_ctx = NonConvertibilityContext {
        curve,
        entitlement_param_form: forms.entitlement_param_form,
        ent_ps: &ent_ps,
        bound_ent_primary: &bound_ent_primary,
        bound_ent_secondary: &bound_ent_secondary,
        enc_mat: &enc_mat,
        coin_grant: &coin_grant,
    };
    verify_non_convertibility_and_capsule_rejection(cap, &non_conv_ctx, recovered_ent_cred)?;

    Ok(Bb1KemConformanceSuccessReturn {
        checks_verified: Bb1KemConformanceCheck::ALL.len(),
    })
}
