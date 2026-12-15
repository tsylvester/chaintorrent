//! Private `BLS12-381` target-group `GT` pairing-product evaluation, exact `(p^12 - 1) / r` adaptation, CFRG `576`-byte `Fq12` serialization, and `SecretWrapper` custody wrapping for [`super`].

use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use zeroize::Zeroize;

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_TARGET_GROUP_BYTES, EncodePairingProductParams,
    MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError, PairingProductCheckReturn,
    PairingProductPayload, SecretMaterialReturn,
};

use super::interface::{Bls12_381ArkworksG1Element, Bls12_381ArkworksG2Element};
use super::point_codec::encode_fq_be;

fn zeroize_fq(element: &mut ark_bls12_381::Fq) {
    (element.0).0.zeroize();
}

fn zeroize_fq2(element: &mut ark_bls12_381::Fq2) {
    zeroize_fq(&mut element.c0);
    zeroize_fq(&mut element.c1);
}

fn zeroize_fq6(element: &mut ark_bls12_381::Fq6) {
    zeroize_fq2(&mut element.c0);
    zeroize_fq2(&mut element.c1);
    zeroize_fq2(&mut element.c2);
}

fn zeroize_fq12(element: &mut ark_bls12_381::Fq12) {
    zeroize_fq6(&mut element.c0);
    zeroize_fq6(&mut element.c1);
}

fn evaluate_reduced_pairing_product(
    payload: PairingProductPayload<'_, Bls12_381ArkworksG1Element, Bls12_381ArkworksG2Element>,
    out_reduced: &mut ark_bls12_381::Fq12,
) -> PairingProductCheckReturn {
    if payload.terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: payload.terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }

    let mut g1_points = Vec::with_capacity(payload.terms.len());
    let mut g2_points = Vec::with_capacity(payload.terms.len());
    for term in payload.terms {
        let g1_affine = term.g1.inner.into_affine();
        let g2_affine = term.g2.inner.into_affine();
        if !g1_affine.is_zero() && !g2_affine.is_zero() {
            g1_points.push(g1_affine);
            g2_points.push(g2_affine);
        }
    }

    if g1_points.is_empty() {
        *out_reduced = ark_bls12_381::Fq12::ONE;
        return Ok(true);
    }

    let mut miller = ark_bls12_381::Bls12_381::multi_miller_loop(g1_points, g2_points);
    *out_reduced = ark_bls12_381::Bls12_381::final_exponentiation(miller)
        .map_or(ark_bls12_381::Fq12::ONE, |output| output.0);
    zeroize_fq12(&mut miller.0);
    Ok(*out_reduced == ark_bls12_381::Fq12::ONE)
}

pub(super) fn pairing_product_is_one_impl(
    payload: PairingProductPayload<'_, Bls12_381ArkworksG1Element, Bls12_381ArkworksG2Element>,
) -> PairingProductCheckReturn {
    let mut reduced = ark_bls12_381::Fq12::ONE;
    let outcome = evaluate_reduced_pairing_product(payload, &mut reduced);
    zeroize_fq12(&mut reduced);
    outcome
}

pub(super) fn encode_pairing_product_impl(
    exact_exponent_inverse: &ark_bls12_381::Fr,
    params: EncodePairingProductParams,
    payload: PairingProductPayload<'_, Bls12_381ArkworksG1Element, Bls12_381ArkworksG2Element>,
) -> SecretMaterialReturn {
    let mut reduced = ark_bls12_381::Fq12::ONE;
    evaluate_reduced_pairing_product(payload, &mut reduced)?;
    let mut exp_limbs = exact_exponent_inverse.into_bigint();
    let mut exact_gt = reduced.pow(exp_limbs.0);
    exp_limbs.0.zeroize();
    zeroize_fq12(&mut reduced);

    let mut coeffs = [
        exact_gt.c0.c0.c0,
        exact_gt.c0.c0.c1,
        exact_gt.c0.c1.c0,
        exact_gt.c0.c1.c1,
        exact_gt.c0.c2.c0,
        exact_gt.c0.c2.c1,
        exact_gt.c1.c0.c0,
        exact_gt.c1.c0.c1,
        exact_gt.c1.c1.c0,
        exact_gt.c1.c1.c1,
        exact_gt.c1.c2.c0,
        exact_gt.c1.c2.c1,
    ];
    zeroize_fq12(&mut exact_gt);

    let mut secret_bytes = Vec::with_capacity(BLS12_381_TARGET_GROUP_BYTES);
    for coeff in &mut coeffs {
        let mut be = encode_fq_be(coeff);
        debug_assert_eq!(be.len(), BLS12_381_BASE_FIELD_BYTES);
        secret_bytes.extend_from_slice(&be);
        be.zeroize();
        zeroize_fq(coeff);
    }

    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: params.form_descriptor,
        secret_bytes,
    })
    .map_err(|source| PairingCapabilityError::SecretWrapper { source })
}
