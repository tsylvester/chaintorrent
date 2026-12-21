//! Algebraic ring, NTT, inner-product, conjugation, and center-lift conformance law helpers (`1..=6`) invoked by
//! [`super::mock_conformance::run_lattice_ring_conformance`].

#![allow(clippy::expect_used)]

use super::interface::{
    LatticeRingError, PrimeRingDescriptor, RingPolynomial, RingPolynomialConstructorParams,
    SignedPolynomial,
};
use super::interface_ops::{
    CenterLiftParams, CenterLiftPayload, EmbedSignedParams, EmbedSignedPayload, NttAddParams,
    NttAddPayload, NttForwardParams, NttForwardPayload, NttInnerProductParams,
    NttInnerProductPayload, NttInverseParams, NttInversePayload, NttPointwiseMulParams,
    NttPointwiseMulPayload, RingAddModParams, RingAddModPayload, RingConjugateAutomorphismParams,
    RingConjugateAutomorphismPayload, RingMultiplyParams, RingMultiplyPayload, RingNegModParams,
    RingNegModPayload, RingSubModParams, RingSubModPayload, SignedAddParams, SignedAddPayload,
    SignedNegacyclicInnerProductParams, SignedNegacyclicInnerProductPayload,
    SignedNegacyclicMulParams, SignedNegacyclicMulPayload,
};
use super::interface_packing::ILatticeRingCapability;
use super::mock_conformance::{LatticeRingConformanceCheck, LatticeRingConformanceError};
pub(super) use super::mock_conformance_packing_laws::verify_structural_and_packing_laws;

pub(super) fn map_op_err(
    check: LatticeRingConformanceCheck,
    ring: &PrimeRingDescriptor,
    sample_index: u64,
    error: LatticeRingError,
) -> LatticeRingConformanceError {
    LatticeRingConformanceError::OperationFailed {
        check,
        degree: ring.degree(),
        modulus: ring.modulus(),
        sample_index,
        error,
    }
}

pub(super) fn ensure_law(
    condition: bool,
    check: LatticeRingConformanceCheck,
    ring: &PrimeRingDescriptor,
    sample_index: u64,
) -> Result<(), LatticeRingConformanceError> {
    if condition {
        Ok(())
    } else {
        Err(LatticeRingConformanceError::AlgebraicIdentityMismatch {
            check,
            degree: ring.degree(),
            modulus: ring.modulus(),
            sample_index,
        })
    }
}

/// Verifies laws 1 through 6 on `(ring, lhs, rhs, signed_sample)`.
pub(super) fn verify_ring_sample_laws<C: ILatticeRingCapability>(
    cap: &C,
    ring: &PrimeRingDescriptor,
    lhs: &RingPolynomial,
    rhs: &RingPolynomial,
    signed_sample: &SignedPolynomial,
    sample_index: u64,
) -> Result<(), LatticeRingConformanceError> {
    let degree = ring.degree();
    let zero_poly = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients: vec![0_u64; degree.degree()],
    })
    .expect("zero polynomial valid");

    // 1. AdditiveAbelianGroupIdentities
    let check1 = LatticeRingConformanceCheck::AdditiveAbelianGroupIdentities;
    let ab = cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload { lhs, rhs },
        )
        .map_err(|e| map_op_err(check1, ring, sample_index, e))?
        .sum;
    let ba = cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload { lhs: rhs, rhs: lhs },
        )
        .map_err(|e| map_op_err(check1, ring, sample_index, e))?
        .sum;
    let neg_b = cap
        .neg_mod(
            RingNegModParams { ring: ring.clone() },
            RingNegModPayload { polynomial: rhs },
        )
        .map_err(|e| map_op_err(check1, ring, sample_index, e))?
        .negated;
    let sub_ab = cap
        .sub_mod(
            RingSubModParams { ring: ring.clone() },
            RingSubModPayload { lhs, rhs },
        )
        .map_err(|e| map_op_err(check1, ring, sample_index, e))?
        .difference;
    let add_a_neg_b = cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload { lhs, rhs: &neg_b },
        )
        .map_err(|e| map_op_err(check1, ring, sample_index, e))?
        .sum;
    let b_plus_neg_b = cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload {
                lhs: rhs,
                rhs: &neg_b,
            },
        )
        .map_err(|e| map_op_err(check1, ring, sample_index, e))?
        .sum;
    ensure_law(
        ab == ba && sub_ab == add_a_neg_b && b_plus_neg_b == zero_poly,
        check1,
        ring,
        sample_index,
    )?;

    // 2. DistributiveRingMultiplication & 3. NttRoundTripAndConvolutionIsomorphism
    let check2 = LatticeRingConformanceCheck::DistributiveRingMultiplication;
    let check3 = LatticeRingConformanceCheck::NttRoundTripAndConvolutionIsomorphism;
    let lhs_ntt = cap
        .ntt_forward(
            NttForwardParams { ring: ring.clone() },
            NttForwardPayload { polynomial: lhs },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .ntt_polynomial;
    let lhs_rt = cap
        .ntt_inverse(
            NttInverseParams { ring: ring.clone() },
            NttInversePayload {
                ntt_polynomial: &lhs_ntt,
            },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .polynomial;
    ensure_law(&lhs_rt == lhs, check3, ring, sample_index)?;

    let rhs_ntt = cap
        .ntt_forward(
            NttForwardParams { ring: ring.clone() },
            NttForwardPayload { polynomial: rhs },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .ntt_polynomial;
    let prod_ab = cap
        .multiply_polynomials(
            RingMultiplyParams { ring: ring.clone() },
            RingMultiplyPayload { lhs, rhs },
        )
        .map_err(|e| map_op_err(check2, ring, sample_index, e))?
        .product;
    let prod_ba = cap
        .multiply_polynomials(
            RingMultiplyParams { ring: ring.clone() },
            RingMultiplyPayload { lhs: rhs, rhs: lhs },
        )
        .map_err(|e| map_op_err(check2, ring, sample_index, e))?
        .product;
    let embedded_s = cap
        .embed_signed(
            EmbedSignedParams { ring: ring.clone() },
            EmbedSignedPayload {
                polynomial: signed_sample,
            },
        )
        .map_err(|e| map_op_err(check2, ring, sample_index, e))?
        .polynomial;
    let b_plus_s = cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload {
                lhs: rhs,
                rhs: &embedded_s,
            },
        )
        .map_err(|e| map_op_err(check2, ring, sample_index, e))?
        .sum;
    let left_dist = cap
        .multiply_polynomials(
            RingMultiplyParams { ring: ring.clone() },
            RingMultiplyPayload {
                lhs,
                rhs: &b_plus_s,
            },
        )
        .map_err(|e| map_op_err(check2, ring, sample_index, e))?
        .product;
    let prod_as = cap
        .multiply_polynomials(
            RingMultiplyParams { ring: ring.clone() },
            RingMultiplyPayload {
                lhs,
                rhs: &embedded_s,
            },
        )
        .map_err(|e| map_op_err(check2, ring, sample_index, e))?
        .product;
    let right_dist = cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload {
                lhs: &prod_ab,
                rhs: &prod_as,
            },
        )
        .map_err(|e| map_op_err(check2, ring, sample_index, e))?
        .sum;
    ensure_law(
        prod_ab == prod_ba && left_dist == right_dist,
        check2,
        ring,
        sample_index,
    )?;

    // Check small signed convolution isomorphism against NTT multiplication
    let signed_sq = cap
        .signed_negacyclic_mul(
            SignedNegacyclicMulParams { degree },
            SignedNegacyclicMulPayload {
                lhs: signed_sample,
                rhs: signed_sample,
            },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .product;
    let expected_sq_mod_p = cap
        .embed_signed(
            EmbedSignedParams { ring: ring.clone() },
            EmbedSignedPayload {
                polynomial: &signed_sq,
            },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .polynomial;
    let ntt_sq = cap
        .multiply_polynomials(
            RingMultiplyParams { ring: ring.clone() },
            RingMultiplyPayload {
                lhs: &embedded_s,
                rhs: &embedded_s,
            },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .product;
    let slot_sum = cap
        .ntt_add(
            NttAddParams { ring: ring.clone() },
            NttAddPayload {
                lhs: &lhs_ntt,
                rhs: &rhs_ntt,
            },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .sum;
    let inv_slot_sum = cap
        .ntt_inverse(
            NttInverseParams { ring: ring.clone() },
            NttInversePayload {
                ntt_polynomial: &slot_sum,
            },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .polynomial;
    let slot_mul = cap
        .ntt_pointwise_mul(
            NttPointwiseMulParams { ring: ring.clone() },
            NttPointwiseMulPayload {
                lhs: &lhs_ntt,
                rhs: &rhs_ntt,
            },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .product;
    let inv_slot_mul = cap
        .ntt_inverse(
            NttInverseParams { ring: ring.clone() },
            NttInversePayload {
                ntt_polynomial: &slot_mul,
            },
        )
        .map_err(|e| map_op_err(check3, ring, sample_index, e))?
        .polynomial;
    ensure_law(
        ntt_sq == expected_sq_mod_p && inv_slot_sum == ab && inv_slot_mul == prod_ab,
        check3,
        ring,
        sample_index,
    )?;

    // 4. NttInnerProductEquivalence
    let check4 = LatticeRingConformanceCheck::NttInnerProductEquivalence;
    let s_ntt = cap
        .ntt_forward(
            NttForwardParams { ring: ring.clone() },
            NttForwardPayload {
                polynomial: &embedded_s,
            },
        )
        .map_err(|e| map_op_err(check4, ring, sample_index, e))?
        .ntt_polynomial;
    let ip_ntt = cap
        .ntt_inner_product(
            NttInnerProductParams { ring: ring.clone() },
            NttInnerProductPayload {
                lhs: &[lhs_ntt, lhs_ntt_clone_or_ref(&s_ntt)],
                rhs: &[rhs_ntt, s_ntt],
            },
        )
        .map_err(|e| map_op_err(check4, ring, sample_index, e))?
        .inner_product;
    let ip_poly = cap
        .ntt_inverse(
            NttInverseParams { ring: ring.clone() },
            NttInversePayload {
                ntt_polynomial: &ip_ntt,
            },
        )
        .map_err(|e| map_op_err(check4, ring, sample_index, e))?
        .polynomial;
    let expected_ip = cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload {
                lhs: &prod_ab,
                rhs: &ntt_sq,
            },
        )
        .map_err(|e| map_op_err(check4, ring, sample_index, e))?
        .sum;
    let signed_ip = cap
        .signed_negacyclic_inner_product(
            SignedNegacyclicInnerProductParams { degree },
            SignedNegacyclicInnerProductPayload {
                lhs: &[signed_sample.clone(), signed_sample.clone()],
                rhs: &[signed_sample.clone(), signed_sample.clone()],
            },
        )
        .map_err(|e| map_op_err(check4, ring, sample_index, e))?
        .inner_product;
    let expected_signed_ip = cap
        .signed_add(
            SignedAddParams { degree },
            SignedAddPayload {
                lhs: &signed_sq,
                rhs: &signed_sq,
            },
        )
        .map_err(|e| map_op_err(check4, ring, sample_index, e))?
        .sum;
    ensure_law(
        ip_poly == expected_ip && signed_ip == expected_signed_ip,
        check4,
        ring,
        sample_index,
    )?;

    // 5. ConjugationAutomorphismInvolution
    let check5 = LatticeRingConformanceCheck::ConjugationAutomorphismInvolution;
    let conj_a = cap
        .conjugate_automorphism(
            RingConjugateAutomorphismParams { ring: ring.clone() },
            RingConjugateAutomorphismPayload { polynomial: lhs },
        )
        .map_err(|e| map_op_err(check5, ring, sample_index, e))?
        .conjugated;
    let conj_twice = cap
        .conjugate_automorphism(
            RingConjugateAutomorphismParams { ring: ring.clone() },
            RingConjugateAutomorphismPayload {
                polynomial: &conj_a,
            },
        )
        .map_err(|e| map_op_err(check5, ring, sample_index, e))?
        .conjugated;
    ensure_law(&conj_twice == lhs, check5, ring, sample_index)?;

    // 6. CenterLiftAndSignedEmbeddingRoundTrip
    let check6 = LatticeRingConformanceCheck::CenterLiftAndSignedEmbeddingRoundTrip;
    let lifted = cap
        .center_lift(
            CenterLiftParams { ring: ring.clone() },
            CenterLiftPayload { polynomial: lhs },
        )
        .map_err(|e| map_op_err(check6, ring, sample_index, e))?
        .centered;
    let half_p =
        i64::try_from(ring.modulus().saturating_sub(1).wrapping_shr(1)).expect("half_p fits i64");
    let min_half_p = half_p.saturating_neg();
    let bounds_ok = lifted
        .coefficients()
        .iter()
        .all(|&c| (min_half_p..=half_p).contains(&c));
    let re_embedded = cap
        .embed_signed(
            EmbedSignedParams { ring: ring.clone() },
            EmbedSignedPayload {
                polynomial: &lifted,
            },
        )
        .map_err(|e| map_op_err(check6, ring, sample_index, e))?
        .polynomial;
    ensure_law(bounds_ok && &re_embedded == lhs, check6, ring, sample_index)?;

    Ok(())
}

fn lhs_ntt_clone_or_ref(ntt: &super::interface::NttPolynomial) -> super::interface::NttPolynomial {
    ntt.clone()
}
