//! Private `halo2curves::bls12381` multi-pair optimal ate pairing verification and exact `(p^12 - 1) / r` `Bls12_381Cfrg` `GT` serialization for [`super`].

use std::ops::Mul as _;

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use halo2curves::bls12381::{Fq, Fq12, Fr, G1Affine, G2Affine, Gt, multi_miller_loop};
use halo2curves::ff::Field as _;
use halo2curves::group::{Curve as _, prime::PrimeCurveAffine as _};
use halo2curves::pairing::MillerLoopResult as _;
use zeroize::Zeroize as _;

use crate::pairing_trait::{
    BLS12_381_BASE_FIELD_BYTES, BLS12_381_TARGET_GROUP_BYTES, EncodePairingProductParams,
    MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError, PairingProductCheckReturn,
    PairingProductPayload, SecretMaterialReturn,
};

use super::interface::{Bls12_381Halo2CurvesG1Element, Bls12_381Halo2CurvesG2Element};

struct PreparedAffinePair {
    g1: G1Affine,
    g2: G2Affine,
}

fn validate_pairing_arity(
    payload: &PairingProductPayload<
        '_,
        Bls12_381Halo2CurvesG1Element,
        Bls12_381Halo2CurvesG2Element,
    >,
) -> Result<(), PairingCapabilityError> {
    if payload.terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: payload.terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }
    Ok(())
}

fn evaluate_reduced_pairing_gt(
    payload: PairingProductPayload<
        '_,
        Bls12_381Halo2CurvesG1Element,
        Bls12_381Halo2CurvesG2Element,
    >,
) -> Gt {
    let mut non_identity = Vec::with_capacity(payload.terms.len());
    for term in payload.terms {
        let g1 = term.g1.inner.to_affine();
        let g2 = term.g2.inner.to_affine();
        if !bool::from(g1.is_identity()) && !bool::from(g2.is_identity()) {
            non_identity.push(PreparedAffinePair { g1, g2 });
        }
    }
    if non_identity.is_empty() {
        return Gt::identity();
    }
    let refs: Vec<(&G1Affine, &G2Affine)> = non_identity
        .iter()
        .map(|pair| (&pair.g1, &pair.g2))
        .collect();
    let mut miller = multi_miller_loop(&refs);
    let gt = miller.final_exponentiation();
    miller = Fq12::ZERO;
    std::hint::black_box(&miller);
    gt
}

fn serialize_cfrg_fq12(value: &Fq12) -> [u8; BLS12_381_TARGET_GROUP_BYTES] {
    let coefficients: [&Fq; 12] = [
        value.c0().c0().c0(),
        value.c0().c0().c1(),
        value.c0().c1().c0(),
        value.c0().c1().c1(),
        value.c0().c2().c0(),
        value.c0().c2().c1(),
        value.c1().c0().c0(),
        value.c1().c0().c1(),
        value.c1().c1().c0(),
        value.c1().c1().c1(),
        value.c1().c2().c0(),
        value.c1().c2().c1(),
    ];
    let mut out = [0_u8; BLS12_381_TARGET_GROUP_BYTES];
    let mut offset = 0_usize;
    for coeff in coefficients {
        let mut coeff_be = coeff.to_bytes();
        let next_offset = offset.saturating_add(BLS12_381_BASE_FIELD_BYTES);
        out[offset..next_offset].copy_from_slice(&coeff_be);
        coeff_be.zeroize();
        offset = next_offset;
    }
    out
}

pub(super) fn pairing_product_is_one(
    payload: PairingProductPayload<
        '_,
        Bls12_381Halo2CurvesG1Element,
        Bls12_381Halo2CurvesG2Element,
    >,
) -> PairingProductCheckReturn {
    validate_pairing_arity(&payload)?;
    let mut reduced_gt = evaluate_reduced_pairing_gt(payload);
    let verdict = reduced_gt == Gt::identity();
    reduced_gt = Gt::identity();
    std::hint::black_box(&reduced_gt);
    Ok(verdict)
}

pub(super) fn encode_pairing_product(
    exact_gt_exponent_scalar: &Fr,
    params: EncodePairingProductParams,
    payload: PairingProductPayload<
        '_,
        Bls12_381Halo2CurvesG1Element,
        Bls12_381Halo2CurvesG2Element,
    >,
) -> SecretMaterialReturn {
    validate_pairing_arity(&payload)?;
    let mut reduced_gt = evaluate_reduced_pairing_gt(payload);
    let mut exact_gt = reduced_gt.mul(exact_gt_exponent_scalar);
    reduced_gt = Gt::identity();
    std::hint::black_box(&reduced_gt);

    let mut exact_fq12 = *exact_gt.inner();
    exact_gt = Gt::identity();
    std::hint::black_box(&exact_gt);

    let mut encoded_stack = serialize_cfrg_fq12(&exact_fq12);
    exact_fq12 = Fq12::ZERO;
    std::hint::black_box(&exact_fq12);

    let secret_bytes = encoded_stack.to_vec();
    encoded_stack.zeroize();

    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: params.form_descriptor,
        secret_bytes,
    })
    .map_err(|source| PairingCapabilityError::SecretWrapper { source })
}
