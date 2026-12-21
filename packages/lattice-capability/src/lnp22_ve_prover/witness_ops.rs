//! Non-consuming witness extraction (`extract_delivery_witness`) and boundary single-use product inspection for
//! [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper};
use protocol_products::credential_forms::{
    CredentialFormsError, ReissueWitnessProduct, ReissueWitnessProductReceiptParams,
    ReissueWitnessView, WitnessOrigin,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeFormsError, WrapCoinsProduct, WrapCoinsProductReceiptParams, WrapCoinsView,
};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use crate::c12_mp_kem::{MIN_COSET_PERTURBATION_PACK_BOUND, MIN_CREDENTIAL_SECRET_PACK_BOUND};
use crate::mlwe_envelope_pop::{
    IMlweEnvelopePopCapability, MlweEnvelopeParameterSet, MlweParameterPreset,
    MlweSecurityCategory, UnpackWrapCoinsParams, UnpackWrapCoinsPayload,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, RING_DEGREE_PRIMARY, SignedPolynomial,
    SignedPolynomialConstructorParams, UnpackSecretPolynomialsParams,
    UnpackSecretPolynomialsPayload,
};

use super::interface::{Lnp22VeParameterSet, Lnp22VeProverError};
use super::interface_containers::{
    Lnp22VeDeliveryWitness, Lnp22VeDeliveryWitnessConstructorParams, Lnp22VePreparedStatement,
    Lnp22VePublicParameters,
};
use super::interface_ops::{
    ExtractDeliveryWitnessParams, ExtractDeliveryWitnessPayload, ExtractDeliveryWitnessReturn,
    ExtractDeliveryWitnessSuccessReturn, Lnp22VeWitnessSource,
};
use super::secret_containers::{scrub_signed_polynomial, scrub_signed_polynomial_vec};
pub(super) use super::witness_claim_ops::{
    EvaluatedActiveClaim, eval_rp_ntt_matrix_times_signed_vec,
    evaluate_and_verify_active_claim_vectors, get_or_init_a_rest_ntt, get_or_init_statement_rp_ntt,
    reconstruct_a_head, verify_envelope_ciphertext_reproduction,
};

struct TernaryBinarySplit {
    b_eph_pos: Vec<SignedPolynomial>,
    b_eph_neg: Vec<SignedPolynomial>,
}

struct UnpackedBoundaryWitnessBundle {
    e_rest: Vec<SignedPolynomial>,
    coset_r: Option<SignedPolynomial>,
    coins: crate::mlwe_envelope_pop::MlweSampledWrapCoins,
}

/// Decomposes ternary `s_{eph} ∈ {-1, 0, 1}^{ν_{env} × 256}` in constant time into binary `(b_eph_pos, b_eph_neg)`.
fn decompose_ternary_seph_ct(
    s_eph: &[SignedPolynomial],
) -> Result<TernaryBinarySplit, Lnp22VeProverError> {
    let degree = CyclotomicDegree::Primary256;
    let mut b_pos = Vec::with_capacity(s_eph.len());
    let mut b_neg = Vec::with_capacity(s_eph.len());
    for poly in s_eph {
        let mut pos_c = vec![0_i64; RING_DEGREE_PRIMARY];
        let mut neg_c = vec![0_i64; RING_DEGREE_PRIMARY];
        for ((p_slot, n_slot), &val) in pos_c
            .iter_mut()
            .zip(neg_c.iter_mut())
            .zip(poly.coefficients().iter())
        {
            let is_pos = val.ct_eq(&1_i64);
            let is_neg = val.ct_eq(&(-1_i64));
            *p_slot = i64::conditional_select(&0_i64, &1_i64, is_pos);
            *n_slot = i64::conditional_select(&0_i64, &1_i64, is_neg);
        }
        let pos_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree,
            coefficients: pos_c.clone(),
        })
        .map_err(Lnp22VeProverError::LatticeRing)?;
        pos_c.as_mut_slice().zeroize();
        let neg_poly = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree,
            coefficients: neg_c.clone(),
        })
        .map_err(Lnp22VeProverError::LatticeRing)?;
        neg_c.as_mut_slice().zeroize();
        b_pos.push(pos_poly);
        b_neg.push(neg_poly);
    }
    Ok(TernaryBinarySplit {
        b_eph_pos: b_pos,
        b_eph_neg: b_neg,
    })
}

/// Builds a matching [`MlweEnvelopeParameterSet`] for `parameter_set` to delegate `unpack_wrap_coins`.
fn build_matching_mlwe_parameter_set(
    parameter_set: &Lnp22VeParameterSet,
) -> Result<MlweEnvelopeParameterSet, Lnp22VeProverError> {
    let base_preset = match parameter_set.capability_choice() {
        protocol_products::credential_forms::AlgebraicCapabilityChoice::ModuleLweCat3 => {
            MlweParameterPreset::Cat3SubgaussianFo
        }
        protocol_products::credential_forms::AlgebraicCapabilityChoice::ModuleLweCat5 => {
            MlweParameterPreset::Cat5SubgaussianFo
        }
        protocol_products::credential_forms::AlgebraicCapabilityChoice::Bls12_381
        | protocol_products::credential_forms::AlgebraicCapabilityChoice::Bn254
        | protocol_products::credential_forms::AlgebraicCapabilityChoice::DualModuleLweBls12_381 => {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
    };
    for candidate in [
        base_preset,
        MlweParameterPreset::Cat3CauchySchwarzZeroError,
        MlweParameterPreset::Cat5CauchySchwarzZeroError,
    ] {
        if let Ok(mlwe_ps) = MlweEnvelopeParameterSet::from_preset(candidate)
            && mlwe_ps.payload_ring() == parameter_set.payload_ring()
            && mlwe_ps.nu_env() == parameter_set.nu_env()
            && mlwe_ps.e_rest_len() == parameter_set.e_rest_len()
        {
            return Ok(mlwe_ps);
        }
    }
    let security_category = match parameter_set.capability_choice() {
        protocol_products::credential_forms::AlgebraicCapabilityChoice::ModuleLweCat3 => {
            MlweSecurityCategory::Cat3
        }
        protocol_products::credential_forms::AlgebraicCapabilityChoice::ModuleLweCat5
        | protocol_products::credential_forms::AlgebraicCapabilityChoice::Bls12_381
        | protocol_products::credential_forms::AlgebraicCapabilityChoice::Bn254
        | protocol_products::credential_forms::AlgebraicCapabilityChoice::DualModuleLweBls12_381 => {
            MlweSecurityCategory::Cat5
        }
    };
    let nu_128 = u128::try_from(parameter_set.nu_env())
        .map_err(|_| Lnp22VeProverError::ParameterSetMismatch)?;
    MlweEnvelopeParameterSet::try_new(
        crate::mlwe_envelope_pop::MlweEnvelopeParameterSetConstructorParams {
            security_category,
            payload_ring: parameter_set.payload_ring().clone(),
            nu_env: parameter_set.nu_env(),
            e_rest_len: parameter_set.e_rest_len(),
            payload_abs_bound: parameter_set.norm_bounds().max_credential_linf(),
            pop_abdlop: MlweEnvelopeParameterSet::from_preset(base_preset)
                .map_err(Lnp22VeProverError::MlweEnvelopePop)?
                .pop_abdlop()
                .clone(),
            pop_bound_squared: nu_128.saturating_mul(2_048),
            max_pop_rejection_trials: 16,
        },
    )
    .map_err(Lnp22VeProverError::MlweEnvelopePop)
}

/// Non-consumingly unpacks `(e_rest, coset_perturbation_r)` from `ReissueWitnessProduct` and `WrapCoinsProduct`.
fn unpack_boundary_witness_and_coins<R, M>(
    ring_cap: &R,
    mlwe_cap: &M,
    public_parameters: &Lnp22VePublicParameters,
    prepared_statement: &Lnp22VePreparedStatement,
    witness_product: &ReissueWitnessProduct,
    wrap_coins_product: &WrapCoinsProduct,
) -> Result<UnpackedBoundaryWitnessBundle, Lnp22VeProverError>
where
    R: ILatticeRingCapability,
    M: IMlweEnvelopePopCapability,
{
    let expected_origin = prepared_statement.purpose().witness_origin();
    let wit_form = witness_product.form_descriptor();
    if wit_form.witness_origin() != expected_origin {
        return Err(Lnp22VeProverError::WitnessOriginMismatch {
            expected_origin,
            actual_origin: wit_form.witness_origin(),
        });
    }
    if wit_form.credential_form() != prepared_statement.credential_form() {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }
    if wit_form.identity_scope() != prepared_statement.identity_scope() {
        return Err(Lnp22VeProverError::IdentityScopeMismatch {
            expected_scope: prepared_statement.identity_scope(),
            actual_scope: wit_form.identity_scope(),
        });
    }
    let wc_form = wrap_coins_product.form_descriptor();
    if wc_form.credential_form() != Some(prepared_statement.credential_form()) {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }
    if wc_form.identity_scope() != Some(prepared_statement.identity_scope()) {
        let actual_scope = wc_form
            .identity_scope()
            .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
        return Err(Lnp22VeProverError::IdentityScopeMismatch {
            expected_scope: prepared_statement.identity_scope(),
            actual_scope,
        });
    }
    if prepared_statement.purpose() == DeliveryPurpose::Grant {
        witness_product
            .admit_holder_assisted_grant()
            .map_err(Lnp22VeProverError::CredentialForms)?;
        wrap_coins_product
            .admit_holder_assisted_grant()
            .map_err(Lnp22VeProverError::EnvelopeForms)?;
    }

    let wit_view = witness_product
        .decode_receipt(ReissueWitnessProductReceiptParams {
            accepted_form: wit_form,
        })
        .map_err(Lnp22VeProverError::CredentialForms)?;
    let (wit_digest, erest_secret, coset_secret): (_, &SecretWrapper, Option<&SecretWrapper>) =
        match &wit_view {
            ReissueWitnessView::C12MpCat3AssetMint(v)
            | ReissueWitnessView::C12MpCat5AssetMint(v) => {
                (&v.parameter_set_digest, &v.credential_e_rest, None)
            }
            ReissueWitnessView::C12MpCat3AssetTransfer(v)
            | ReissueWitnessView::C12MpCat5AssetTransfer(v) => (
                &v.parameter_set_digest,
                &v.credential_e_rest,
                Some(&v.coset_perturbation_r),
            ),
            ReissueWitnessView::AlternativeDDualEntitlementMint(v) => {
                (&v.parameter_set_digest, &v.credential_e_rest, None)
            }
            ReissueWitnessView::AlternativeDDualEntitlementTransfer(v) => (
                &v.parameter_set_digest,
                &v.credential_e_rest,
                Some(&v.coset_perturbation_r),
            ),
            ReissueWitnessView::BonehBoyenBls12_381AssetMint(_)
            | ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(_)
            | ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(_)
            | ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(_)
            | ReissueWitnessView::BonehBoyenBn254AssetMint(_)
            | ReissueWitnessView::BonehBoyenBn254AssetTransfer(_)
            | ReissueWitnessView::BonehBoyenBn254EntitlementMint(_)
            | ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(_) => {
                return Err(Lnp22VeProverError::UnsupportedCredentialForm {
                    credential_form: wit_form.credential_form(),
                });
            }
        };
    let wit_digest_bytes = wit_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map_err(|e| {
            Lnp22VeProverError::CredentialForms(CredentialFormsError::DeploymentIdentity(e))
        })?
        .bytes;
    if &wit_digest_bytes != public_parameters.parameter_set_digest() {
        return Err(Lnp22VeProverError::ParameterSetDigestMismatch);
    }

    let wc_view = wrap_coins_product
        .decode_receipt(WrapCoinsProductReceiptParams {
            accepted_form: wc_form,
        })
        .map_err(Lnp22VeProverError::EnvelopeForms)?;
    let (wc_digest, coins_secret) = match &wc_view {
        WrapCoinsView::C12MpCat3AssetMlwe(v) | WrapCoinsView::C12MpCat5AssetMlwe(v) => {
            (&v.parameter_set_digest, &v.lattice_wrap_coins)
        }
        WrapCoinsView::AlternativeDDualEntitlement(v) => {
            (&v.parameter_set_digest, &v.lattice_wrap_coins)
        }
        WrapCoinsView::BonehBoyenBls12_381AssetElGamal(_)
        | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(_)
        | WrapCoinsView::BonehBoyenBn254AssetElGamal(_)
        | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(_)
        | WrapCoinsView::MlKem1024PairwiseSecretSync(_)
        | WrapCoinsView::MlKem1024P384PairwiseSecretSync(_) => {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
    };
    let wc_digest_bytes = wc_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map_err(|e| Lnp22VeProverError::EnvelopeForms(EnvelopeFormsError::DeploymentIdentity(e)))?
        .bytes;
    if &wc_digest_bytes != public_parameters.parameter_set_digest() {
        return Err(Lnp22VeProverError::ParameterSetDigestMismatch);
    }

    let ps = public_parameters.parameter_set();
    let cred_pack_bound = ps
        .norm_bounds()
        .max_credential_linf()
        .max(MIN_CREDENTIAL_SECRET_PACK_BOUND);
    let mut e_rest = ring_cap
        .unpack_secret_polynomials(
            UnpackSecretPolynomialsParams {
                degree: CyclotomicDegree::Primary256,
                polynomial_count: ps.e_rest_len(),
                coefficient_bound: cred_pack_bound,
                expected_material_kind: SecretMaterialKind::ProtocolWitness,
            },
            UnpackSecretPolynomialsPayload {
                secret_wrapper: erest_secret,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .polynomials;

    let coset_r = if let Some(r_sec) = coset_secret {
        let coset_pack_bound = ps
            .norm_bounds()
            .max_coset_r_linf()
            .max(MIN_COSET_PERTURBATION_PACK_BOUND);
        let mut r_vec = match ring_cap.unpack_secret_polynomials(
            UnpackSecretPolynomialsParams {
                degree: CyclotomicDegree::Primary256,
                polynomial_count: 1,
                coefficient_bound: coset_pack_bound,
                expected_material_kind: SecretMaterialKind::ProtocolWitness,
            },
            UnpackSecretPolynomialsPayload {
                secret_wrapper: r_sec,
            },
        ) {
            Ok(ok) => ok.polynomials,
            Err(err) => {
                scrub_signed_polynomial_vec(&mut e_rest);
                return Err(Lnp22VeProverError::LatticeRing(err));
            }
        };
        r_vec.pop()
    } else {
        None
    };

    let mlwe_ps = match build_matching_mlwe_parameter_set(ps) {
        Ok(m) => m,
        Err(err) => {
            scrub_signed_polynomial_vec(&mut e_rest);
            return Err(err);
        }
    };
    let coins = match mlwe_cap.unpack_wrap_coins(
        UnpackWrapCoinsParams {
            parameters: mlwe_ps,
        },
        UnpackWrapCoinsPayload {
            lattice_wrap_coins: coins_secret,
        },
    ) {
        Ok(ok) => ok.wrap_coins,
        Err(err) => {
            scrub_signed_polynomial_vec(&mut e_rest);
            return Err(Lnp22VeProverError::MlweEnvelopePop(err));
        }
    };

    Ok(UnpackedBoundaryWitnessBundle {
        e_rest,
        coset_r,
        coins,
    })
}

/// Non-consumingly extracts and validates [`Lnp22VeDeliveryWitness`] against `public_parameters` and `prepared_statement`.
pub(super) fn extract_delivery_witness_impl<R, M>(
    ring_cap: &R,
    mlwe_cap: &M,
    params: ExtractDeliveryWitnessParams,
    payload: ExtractDeliveryWitnessPayload<'_>,
) -> ExtractDeliveryWitnessReturn
where
    R: ILatticeRingCapability,
    M: IMlweEnvelopePopCapability,
{
    if payload.public_parameters.parameter_set() != &params.parameters
        || payload.prepared_statement.parameter_set() != &params.parameters
    {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }
    if payload.prepared_statement.parameter_set_digest()
        != payload.public_parameters.parameter_set_digest()
    {
        return Err(Lnp22VeProverError::ParameterSetDigestMismatch);
    }
    if payload.prepared_statement.purpose() == DeliveryPurpose::Grant
        && !payload
            .prepared_statement
            .identity_scope()
            .admits_holder_assisted_grant()
    {
        return Err(
            Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement {
                purpose: DeliveryPurpose::Grant,
            },
        );
    }

    let expected_origin = payload.prepared_statement.purpose().witness_origin();
    let (mut e_rest, mut coset_r, s_eph, r_kem_0, e_kem_0, e_kem_1, e_str) =
        match payload.witness_source {
            Lnp22VeWitnessSource::BoundaryProducts {
                witness_product,
                wrap_coins_product,
            } => {
                let unpacked = unpack_boundary_witness_and_coins(
                    ring_cap,
                    mlwe_cap,
                    payload.public_parameters,
                    payload.prepared_statement,
                    witness_product,
                    wrap_coins_product,
                )?;
                (
                    unpacked.e_rest,
                    unpacked.coset_r,
                    unpacked.coins.s_eph().to_vec(),
                    unpacked.coins.r_kem_0().to_vec(),
                    unpacked.coins.e_kem_0().to_vec(),
                    unpacked.coins.e_kem_1().clone(),
                    unpacked.coins.e_str().to_vec(),
                )
            }
            Lnp22VeWitnessSource::AlgebraicMint {
                mint_witness,
                wrap_coins,
            } => {
                if expected_origin != WitnessOrigin::MintIssuance {
                    return Err(Lnp22VeProverError::WitnessOriginMismatch {
                        expected_origin,
                        actual_origin: WitnessOrigin::MintIssuance,
                    });
                }
                if mint_witness.descriptor().credential_form()
                    != payload.prepared_statement.credential_form()
                {
                    return Err(Lnp22VeProverError::ParameterSetMismatch);
                }
                (
                    mint_witness.credential().e_rest().to_vec(),
                    None,
                    wrap_coins.s_eph().to_vec(),
                    wrap_coins.r_kem_0().to_vec(),
                    wrap_coins.e_kem_0().to_vec(),
                    wrap_coins.e_kem_1().clone(),
                    wrap_coins.e_str().to_vec(),
                )
            }
            Lnp22VeWitnessSource::AlgebraicTransfer {
                transfer_witness,
                wrap_coins,
            } => {
                if expected_origin != WitnessOrigin::TransferReissue {
                    return Err(Lnp22VeProverError::WitnessOriginMismatch {
                        expected_origin,
                        actual_origin: WitnessOrigin::TransferReissue,
                    });
                }
                if transfer_witness.descriptor().credential_form()
                    != payload.prepared_statement.credential_form()
                {
                    return Err(Lnp22VeProverError::ParameterSetMismatch);
                }
                (
                    transfer_witness.credential().e_rest().to_vec(),
                    Some(transfer_witness.coset_perturbation_r().clone()),
                    wrap_coins.s_eph().to_vec(),
                    wrap_coins.r_kem_0().to_vec(),
                    wrap_coins.e_kem_0().to_vec(),
                    wrap_coins.e_kem_1().clone(),
                    wrap_coins.e_str().to_vec(),
                )
            }
        };

    let a_head = match reconstruct_a_head(ring_cap, payload.public_parameters, &e_rest) {
        Ok(ah) => ah,
        Err(err) => {
            scrub_signed_polynomial_vec(&mut e_rest);
            if let Some(mut r) = coset_r.take() {
                scrub_signed_polynomial(&mut r);
            }
            return Err(err);
        }
    };
    let TernaryBinarySplit {
        b_eph_pos,
        b_eph_neg,
    } = match decompose_ternary_seph_ct(&s_eph) {
        Ok(split) => split,
        Err(err) => {
            scrub_signed_polynomial_vec(&mut e_rest);
            if let Some(mut r) = coset_r.take() {
                scrub_signed_polynomial(&mut r);
            }
            return Err(err);
        }
    };

    let witness = Lnp22VeDeliveryWitness::try_new(Lnp22VeDeliveryWitnessConstructorParams {
        parameter_set: params.parameters,
        witness_origin: expected_origin,
        a_head,
        e_rest,
        coset_perturbation_r: coset_r,
        b_eph_pos,
        b_eph_neg,
        s_eph,
        r_kem_0,
        e_kem_0,
        e_kem_1,
        e_str,
    })?;

    let mut active_claims =
        evaluate_and_verify_active_claim_vectors(ring_cap, payload.public_parameters, &witness)?;
    for mut entry in active_claims.drain(..) {
        scrub_signed_polynomial_vec(&mut entry.witness_vector);
    }
    verify_envelope_ciphertext_reproduction(ring_cap, payload.prepared_statement, &witness)?;

    Ok(ExtractDeliveryWitnessSuccessReturn { witness })
}
