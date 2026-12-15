//! Exact `(p^12 - 1) / r` `BN254` `EIP-197` target-group `GT` pairing-product verification, exponent adjustment, and serialization.

use core::ops::{Add, Mul, Neg};
use std::sync::OnceLock;

use ark_bn254::{Bn254, Fq12, Fr, G1Affine, G2Affine};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use zeroize::Zeroize;

use crate::pairing_trait::{
    BN254_TARGET_GROUP_BYTES, MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityError,
    PairingCurveIdentifier, PairingProductCheckReturn, PairingTerm, SecretMaterialReturn,
};

use super::interface::{Bn254ArkworksG1Element, Bn254ArkworksG2Element};
use super::point_codecs::fq_to_be_bytes;

/// Positive Barreto-Naehrig curve parameter `x = 4965661367192848881` for `BN254` (`alt_bn128`).
const BN254_PARAMETER_X: u64 = 4_965_661_367_192_848_881;

static EXACT_EXPONENT_ADJUSTMENT_CACHE: OnceLock<Fr> = OnceLock::new();

fn compute_exact_generator_gt_from_miller(miller: Fq12) -> Option<Fq12> {
    let miller_inv = miller.inverse()?;
    let f1 = Mul::mul(miller.frobenius_map(6), miller_inv);
    let f_easy = Mul::mul(f1.frobenius_map(2), f1);

    let z_x1 = f_easy.pow([BN254_PARAMETER_X]);
    let z_x2 = z_x1.pow([BN254_PARAMETER_X]);
    let z_x3 = z_x2.pow([BN254_PARAMETER_X]);
    let z_x4 = z_x3.pow([BN254_PARAMETER_X]);
    let z_x5 = z_x4.pow([BN254_PARAMETER_X]);

    // d(x) = (p^4 - p^2 + 1) / r
    //      = p^3 + (6x^2 + 1) p^2 - (36x^3 + 18x^2 + 6x + 2) p
    //        + (-216x^5 - 108x^4 - 72x^3 + 6x^2 - 6x + 1).
    let part_p3 = f_easy.frobenius_map(3);
    let part_p2 = Mul::mul(z_x2.pow([6_u64]), f_easy).frobenius_map(2);

    let p1_pos = Mul::mul(
        Mul::mul(z_x3.pow([36_u64]), z_x2.pow([18_u64])),
        Mul::mul(z_x1.pow([6_u64]), f_easy.pow([2_u64])),
    );
    let part_p1 = p1_pos.frobenius_map(1).inverse()?;

    let p0_pos = Mul::mul(z_x2.pow([6_u64]), f_easy);
    let p0_neg = Mul::mul(
        Mul::mul(z_x5.pow([216_u64]), z_x4.pow([108_u64])),
        Mul::mul(z_x3.pow([72_u64]), z_x1.pow([6_u64])),
    )
    .inverse()?;
    let part_p0 = Mul::mul(p0_pos, p0_neg);

    Some(Mul::mul(
        Mul::mul(part_p3, part_p2),
        Mul::mul(part_p1, part_p0),
    ))
}

/// Precomputes in `ark_bn254::Fr` the nonzero multiplicative inverse of `ark-bn254`'s Fuentes-Castañeda reduced-pairing multiple `2x(6x^2 + 3x + 1) mod r`, oriented to match exact `(p^12 - 1) / r`.
pub(super) fn precompute_exact_exponent_adjustment() -> Result<Fr, PairingCapabilityError> {
    if let Some(cached) = EXACT_EXPONENT_ADJUSTMENT_CACHE.get() {
        return Ok(*cached);
    }

    let x_fr = Fr::from(BN254_PARAMETER_X);
    let x_sq = x_fr.square();
    let six_x_sq = Mul::mul(Fr::from(6_u64), x_sq);
    let three_x = Mul::mul(Fr::from(3_u64), x_fr);
    let inner_factor = Add::add(Add::add(six_x_sq, three_x), Fr::ONE);
    let two_x = Mul::mul(Fr::from(2_u64), x_fr);
    let multiple = Mul::mul(two_x, inner_factor);

    let Some(inv_pos) = multiple.inverse() else {
        return Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        });
    };

    let mlo = Bn254::multi_miller_loop([G1Affine::generator()], [G2Affine::generator()]);
    let (Some(final_exp), Some(exact_gt)) = (
        Bn254::final_exponentiation(mlo),
        compute_exact_generator_gt_from_miller(mlo.0),
    ) else {
        return Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: PairingCurveIdentifier::Bn254,
        });
    };

    let candidate_pos = final_exp.0.pow(inv_pos.into_bigint());
    let oriented = if candidate_pos == exact_gt {
        inv_pos
    } else {
        Neg::neg(inv_pos)
    };
    let _ = EXACT_EXPONENT_ADJUSTMENT_CACHE.set(oriented);
    Ok(oriented)
}

fn zeroize_fq12(element: &mut Fq12) {
    element.c0.c0.c0.0.0.zeroize();
    element.c0.c0.c1.0.0.zeroize();
    element.c0.c1.c0.0.0.zeroize();
    element.c0.c1.c1.0.0.zeroize();
    element.c0.c2.c0.0.0.zeroize();
    element.c0.c2.c1.0.0.zeroize();
    element.c1.c0.c0.0.0.zeroize();
    element.c1.c0.c1.0.0.zeroize();
    element.c1.c1.c0.0.0.zeroize();
    element.c1.c1.c1.0.0.zeroize();
    element.c1.c2.c0.0.0.zeroize();
    element.c1.c2.c1.0.0.zeroize();
}

fn serialize_fq12_bn254_eip197(element: &Fq12) -> [u8; BN254_TARGET_GROUP_BYTES] {
    let coeffs = [
        element.c0.c0.c0,
        element.c0.c0.c1,
        element.c0.c1.c0,
        element.c0.c1.c1,
        element.c0.c2.c0,
        element.c0.c2.c1,
        element.c1.c0.c0,
        element.c1.c0.c1,
        element.c1.c1.c0,
        element.c1.c1.c1,
        element.c1.c2.c0,
        element.c1.c2.c1,
    ];
    let mut out = [0_u8; BN254_TARGET_GROUP_BYTES];
    for (slot, coeff) in out
        .as_chunks_mut::<EVM_ABI_WORD_BYTES>()
        .0
        .iter_mut()
        .zip(coeffs.iter())
    {
        let mut word = fq_to_be_bytes(coeff);
        slot.copy_from_slice(&word);
        word.zeroize();
    }
    out
}

fn validate_and_evaluate_reduced_pairing(
    terms: &[PairingTerm<Bn254ArkworksG1Element, Bn254ArkworksG2Element>],
) -> Result<Fq12, PairingCapabilityError> {
    if terms.is_empty() {
        return Err(PairingCapabilityError::EmptyPairingTerms);
    }
    if terms.len() > MAX_PAIRING_PRODUCT_PAIRS {
        return Err(PairingCapabilityError::PairingTermsExceedMaximum {
            actual_pairs: terms.len(),
            max_pairs: MAX_PAIRING_PRODUCT_PAIRS,
        });
    }

    let mut g1_affines = Vec::with_capacity(terms.len());
    let mut g2_affines = Vec::with_capacity(terms.len());
    for term in terms {
        let g1_aff = term.g1.inner.into_affine();
        let g2_aff = term.g2.inner.into_affine();
        if !g1_aff.is_zero() && !g2_aff.is_zero() {
            g1_affines.push(g1_aff);
            g2_affines.push(g2_aff);
        }
    }

    if g1_affines.is_empty() {
        return Ok(Fq12::ONE);
    }

    let mlo = Bn254::multi_miller_loop(g1_affines, g2_affines);
    Ok(Bn254::final_exponentiation(mlo).map_or(Fq12::ONE, |output| output.0))
}

/// Evaluates whether `\prod_i e(terms[i].g1, terms[i].g2) == 1_{GT}` over `1..=MAX_PAIRING_PRODUCT_PAIRS` pairs.
pub(super) fn pairing_product_is_one_terms(
    terms: &[PairingTerm<Bn254ArkworksG1Element, Bn254ArkworksG2Element>],
) -> PairingProductCheckReturn {
    let mut reduced = validate_and_evaluate_reduced_pairing(terms)?;
    let is_one = reduced == Fq12::ONE;
    zeroize_fq12(&mut reduced);
    Ok(is_one)
}

/// Evaluates `\prod_i e(terms[i].g1, terms[i].g2)` raised to exact `(p^12 - 1) / r`, serializes `384` `Bn254Eip197` bytes, scrubs transient buffers, and moves into `SecretWrapper` custody.
pub(super) fn encode_pairing_product_terms(
    exact_exponent_adjustment: &Fr,
    form_descriptor: SecretFormDescriptor,
    terms: &[PairingTerm<Bn254ArkworksG1Element, Bn254ArkworksG2Element>],
) -> SecretMaterialReturn {
    let mut reduced = validate_and_evaluate_reduced_pairing(terms)?;
    let mut adj_limbs = exact_exponent_adjustment.into_bigint();
    let mut exact_gt = reduced.pow(adj_limbs);
    adj_limbs.0.zeroize();
    zeroize_fq12(&mut reduced);

    let mut stack_bytes = serialize_fq12_bn254_eip197(&exact_gt);
    zeroize_fq12(&mut exact_gt);
    let secret_bytes = stack_bytes.to_vec();
    stack_bytes.zeroize();

    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    })
    .map_err(|source| PairingCapabilityError::SecretWrapper { source })
}
