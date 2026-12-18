//! Composite CRT `AbdlopRingElement` operations for `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession.

use crate::abdlop_commitment::{
    AbdlopModulusRing, AbdlopModulusRingSource, AbdlopPolynomialRepresentation, AbdlopRingElement,
    AbdlopRingElementConstructorParams,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptor, CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtMultiplyParams,
    CrtMultiplyPayload, CrtRingPolynomial, CrtRingPolynomialConstructorParams,
    ILatticeRingCapability, NttForwardParams, NttForwardPayload, NttInnerProductParams,
    NttInnerProductPayload, NttInverseParams, NttInversePayload, PrimeRingDescriptor,
    RING_DEGREE_PRIMARY, RingAddModParams, RingAddModPayload, RingConjugateAutomorphismParams,
    RingConjugateAutomorphismPayload, RingNegModParams, RingNegModPayload, RingPolynomial,
    RingPolynomialConstructorParams, RingScaleModParams, RingScaleModPayload, RingSubModParams,
    RingSubModPayload, SignedPolynomial,
};

use super::interface::MlweEnvelopePopError;
use super::interface_containers::ExtractedCrtPair;
pub(super) use super::pop_wire::{
    T1PopWireComponents, decode_t1_pop_proof_wire, encode_signed_poly_vec_i64le,
    encode_t1_pop_proof_wire, pack_crt_elements_slice, pack_rp_polynomials_slice,
};

pub(super) fn extract_pop_crt_ring(
    modulus_ring: &AbdlopModulusRing,
) -> Result<&CompositeCrtRingDescriptor, MlweEnvelopePopError> {
    match modulus_ring.source() {
        AbdlopModulusRingSource::CompositeCrt(crt) => Ok(crt),
        AbdlopModulusRingSource::SinglePrime(_) => {
            Err(MlweEnvelopePopError::PopAbdlopConfigurationInvalid)
        }
    }
}

pub(super) fn extract_crt_pair(
    crt: &CompositeCrtRingDescriptor,
    el: &AbdlopRingElement,
) -> Result<ExtractedCrtPair, MlweEnvelopePopError> {
    let Some(aux_slice) = el.auxiliary_coefficients() else {
        return Err(MlweEnvelopePopError::PopAbdlopConfigurationInvalid);
    };
    let primary = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: crt.primary_ring().clone(),
        coefficients: el.primary_coefficients().to_vec(),
    })
    .map_err(MlweEnvelopePopError::LatticeRing)?;
    let auxiliary = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: crt.auxiliary_ring().clone(),
        coefficients: aux_slice.to_vec(),
    })
    .map_err(MlweEnvelopePopError::LatticeRing)?;
    Ok(ExtractedCrtPair { primary, auxiliary })
}

pub(super) fn make_crt_element(
    modulus_ring: &AbdlopModulusRing,
    crt: &CompositeCrtRingDescriptor,
    primary: RingPolynomial,
    auxiliary: RingPolynomial,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
        crt_ring: crt.clone(),
        primary,
        auxiliary,
    })
    .map_err(MlweEnvelopePopError::LatticeRing)?;
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly)),
    })
    .map_err(MlweEnvelopePopError::AbdlopCommitment)
}

pub(super) fn crt_from_u64_slices(
    modulus_ring: &AbdlopModulusRing,
    primary_coeffs: Vec<u64>,
    aux_coeffs: Vec<u64>,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let primary = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: crt.primary_ring().clone(),
        coefficients: primary_coeffs,
    })
    .map_err(MlweEnvelopePopError::LatticeRing)?;
    let auxiliary = RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: crt.auxiliary_ring().clone(),
        coefficients: aux_coeffs,
    })
    .map_err(MlweEnvelopePopError::LatticeRing)?;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

pub(super) fn crt_zero(
    modulus_ring: &AbdlopModulusRing,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    crt_from_u64_slices(
        modulus_ring,
        vec![0_u64; RING_DEGREE_PRIMARY],
        vec![0_u64; RING_DEGREE_PRIMARY],
    )
}

#[cfg(test)]
pub(super) fn crt_constant_u128(
    modulus_ring: &AbdlopModulusRing,
    value: u128,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let p = u128::from(crt.primary_ring().modulus());
    let q2 = u128::from(crt.auxiliary_ring().modulus());
    let mut p_coeffs = vec![0_u64; RING_DEGREE_PRIMARY];
    let mut q_coeffs = vec![0_u64; RING_DEGREE_PRIMARY];
    p_coeffs[0] = u64::try_from(value.checked_rem(p).unwrap_or(0)).unwrap_or(0);
    q_coeffs[0] = u64::try_from(value.checked_rem(q2).unwrap_or(0)).unwrap_or(0);
    crt_from_u64_slices(modulus_ring, p_coeffs, q_coeffs)
}

pub(super) fn compute_pop_power_weights(
    modulus_ring: &AbdlopModulusRing,
    pop_bound_squared: u128,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let p = u128::from(crt.primary_ring().modulus());
    let q2 = u128::from(crt.auxiliary_ring().modulus());
    let bit_width = u128::BITS
        .saturating_sub(pop_bound_squared.leading_zeros())
        .max(1);
    let required_bits = usize::try_from(bit_width)
        .unwrap_or(1)
        .min(RING_DEGREE_PRIMARY);

    let mut p_coeffs = vec![0_u64; RING_DEGREE_PRIMARY];
    let mut q_coeffs = vec![0_u64; RING_DEGREE_PRIMARY];
    for j in 0..required_bits {
        let shift = u32::try_from(j).unwrap_or(0);
        let weight = 1_u128.wrapping_shl(shift);
        if let Some(sp) = p_coeffs.get_mut(j) {
            *sp = u64::try_from(weight.checked_rem(p).unwrap_or(0)).unwrap_or(0);
        }
        if let Some(sq) = q_coeffs.get_mut(j) {
            *sq = u64::try_from(weight.checked_rem(q2).unwrap_or(0)).unwrap_or(0);
        }
    }
    crt_from_u64_slices(modulus_ring, p_coeffs, q_coeffs)
}

pub(super) fn crt_embed_signed<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    poly: &SignedPolynomial,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let crt_poly = ring_cap
        .crt_embed_signed(
            CrtEmbedSignedParams {
                crt_ring: crt.clone(),
            },
            CrtEmbedSignedPayload { polynomial: poly },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .crt_polynomial;
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly)),
    })
    .map_err(MlweEnvelopePopError::AbdlopCommitment)
}

pub(super) fn crt_add<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let lhs_pair = extract_crt_pair(crt, lhs)?;
    let rhs_pair = extract_crt_pair(crt, rhs)?;
    let primary = ring_cap
        .add_mod(
            RingAddModParams {
                ring: crt.primary_ring().clone(),
            },
            RingAddModPayload {
                lhs: &lhs_pair.primary,
                rhs: &rhs_pair.primary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .sum;
    let auxiliary = ring_cap
        .add_mod(
            RingAddModParams {
                ring: crt.auxiliary_ring().clone(),
            },
            RingAddModPayload {
                lhs: &lhs_pair.auxiliary,
                rhs: &rhs_pair.auxiliary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .sum;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

pub(super) fn crt_sub<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let lhs_pair = extract_crt_pair(crt, lhs)?;
    let rhs_pair = extract_crt_pair(crt, rhs)?;
    let primary = ring_cap
        .sub_mod(
            RingSubModParams {
                ring: crt.primary_ring().clone(),
            },
            RingSubModPayload {
                lhs: &lhs_pair.primary,
                rhs: &rhs_pair.primary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .difference;
    let auxiliary = ring_cap
        .sub_mod(
            RingSubModParams {
                ring: crt.auxiliary_ring().clone(),
            },
            RingSubModPayload {
                lhs: &lhs_pair.auxiliary,
                rhs: &rhs_pair.auxiliary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .difference;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

pub(super) fn crt_neg<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let pair = extract_crt_pair(crt, el)?;
    let primary = ring_cap
        .neg_mod(
            RingNegModParams {
                ring: crt.primary_ring().clone(),
            },
            RingNegModPayload {
                polynomial: &pair.primary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .negated;
    let auxiliary = ring_cap
        .neg_mod(
            RingNegModParams {
                ring: crt.auxiliary_ring().clone(),
            },
            RingNegModPayload {
                polynomial: &pair.auxiliary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .negated;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

pub(super) fn crt_scale_u128<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
    scalar: u128,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let pair = extract_crt_pair(crt, el)?;
    let sp = u64::try_from(
        scalar
            .checked_rem(u128::from(crt.primary_ring().modulus()))
            .unwrap_or(0),
    )
    .unwrap_or(0);
    let sq = u64::try_from(
        scalar
            .checked_rem(u128::from(crt.auxiliary_ring().modulus()))
            .unwrap_or(0),
    )
    .unwrap_or(0);
    let primary = ring_cap
        .scale_mod(
            RingScaleModParams {
                ring: crt.primary_ring().clone(),
                scalar: sp,
            },
            RingScaleModPayload {
                polynomial: &pair.primary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .scaled;
    let auxiliary = ring_cap
        .scale_mod(
            RingScaleModParams {
                ring: crt.auxiliary_ring().clone(),
                scalar: sq,
            },
            RingScaleModPayload {
                polynomial: &pair.auxiliary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .scaled;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

pub(super) fn crt_mul<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let lhs_pair = extract_crt_pair(crt, lhs)?;
    let rhs_pair = extract_crt_pair(crt, rhs)?;
    let l_crt = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
        crt_ring: crt.clone(),
        primary: lhs_pair.primary,
        auxiliary: lhs_pair.auxiliary,
    })
    .map_err(MlweEnvelopePopError::LatticeRing)?;
    let r_crt = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
        crt_ring: crt.clone(),
        primary: rhs_pair.primary,
        auxiliary: rhs_pair.auxiliary,
    })
    .map_err(MlweEnvelopePopError::LatticeRing)?;
    let prod_crt = ring_cap
        .crt_multiply(
            CrtMultiplyParams {
                crt_ring: crt.clone(),
            },
            CrtMultiplyPayload {
                lhs: &l_crt,
                rhs: &r_crt,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .product;
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(prod_crt)),
    })
    .map_err(MlweEnvelopePopError::AbdlopCommitment)
}

pub(super) fn crt_conjugate<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let pair = extract_crt_pair(crt, el)?;
    let primary = ring_cap
        .conjugate_automorphism(
            RingConjugateAutomorphismParams {
                ring: crt.primary_ring().clone(),
            },
            RingConjugateAutomorphismPayload {
                polynomial: &pair.primary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .conjugated;
    let auxiliary = ring_cap
        .conjugate_automorphism(
            RingConjugateAutomorphismParams {
                ring: crt.auxiliary_ring().clone(),
            },
            RingConjugateAutomorphismPayload {
                polynomial: &pair.auxiliary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .conjugated;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

fn trace_prime<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
) -> Result<RingPolynomial, MlweEnvelopePopError> {
    let conj = ring_cap
        .conjugate_automorphism(
            RingConjugateAutomorphismParams { ring: ring.clone() },
            RingConjugateAutomorphismPayload { polynomial: poly },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .conjugated;
    let sum = ring_cap
        .add_mod(
            RingAddModParams { ring: ring.clone() },
            RingAddModPayload {
                lhs: poly,
                rhs: &conj,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .sum;
    let inv2 = ring.modulus().saturating_add(1).checked_div(2).unwrap_or(1);
    ring_cap
        .scale_mod(
            RingScaleModParams {
                ring: ring.clone(),
                scalar: inv2,
            },
            RingScaleModPayload { polynomial: &sum },
        )
        .map(|ok| ok.scaled)
        .map_err(MlweEnvelopePopError::LatticeRing)
}

pub(super) fn crt_trace<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let pair = extract_crt_pair(crt, el)?;
    let primary = trace_prime(ring_cap, crt.primary_ring(), &pair.primary)?;
    let auxiliary = trace_prime(ring_cap, crt.auxiliary_ring(), &pair.auxiliary)?;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

fn shift_x128_prime(
    ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
) -> Result<RingPolynomial, MlweEnvelopePopError> {
    let p = ring.modulus();
    let src = poly.coefficients();
    let mut out = vec![0_u64; RING_DEGREE_PRIMARY];
    for k in 0..128_usize {
        let val = src.get(k).copied().unwrap_or(0);
        if let Some(slot) = out.get_mut(k.saturating_add(128)) {
            *slot = val;
        }
    }
    for k in 128..RING_DEGREE_PRIMARY {
        let val = src.get(k).copied().unwrap_or(0);
        let neg_val = if val == 0 { 0 } else { p.saturating_sub(val) };
        if let Some(slot) = out.get_mut(k.saturating_sub(128)) {
            *slot = neg_val;
        }
    }
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients: out,
    })
    .map_err(MlweEnvelopePopError::LatticeRing)
}

pub(super) fn crt_shift_x128(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let pair = extract_crt_pair(crt, el)?;
    let primary = shift_x128_prime(crt.primary_ring(), &pair.primary)?;
    let auxiliary = shift_x128_prime(crt.auxiliary_ring(), &pair.auxiliary)?;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

pub(super) fn crt_inner_product<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &[AbdlopRingElement],
    rhs: &[AbdlopRingElement],
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    if lhs.is_empty() || lhs.len() != rhs.len() {
        return crt_zero(modulus_ring);
    }
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let p_ring = crt.primary_ring();
    let q2_ring = crt.auxiliary_ring();

    let mut l_p_ntt = Vec::with_capacity(lhs.len());
    let mut l_q_ntt = Vec::with_capacity(lhs.len());
    let mut r_p_ntt = Vec::with_capacity(rhs.len());
    let mut r_q_ntt = Vec::with_capacity(rhs.len());

    for (l_el, r_el) in lhs.iter().zip(rhs) {
        let lhs_pair = extract_crt_pair(crt, l_el)?;
        let rhs_pair = extract_crt_pair(crt, r_el)?;
        l_p_ntt.push(
            ring_cap
                .ntt_forward(
                    NttForwardParams {
                        ring: p_ring.clone(),
                    },
                    NttForwardPayload {
                        polynomial: &lhs_pair.primary,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .ntt_polynomial,
        );
        l_q_ntt.push(
            ring_cap
                .ntt_forward(
                    NttForwardParams {
                        ring: q2_ring.clone(),
                    },
                    NttForwardPayload {
                        polynomial: &lhs_pair.auxiliary,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .ntt_polynomial,
        );
        r_p_ntt.push(
            ring_cap
                .ntt_forward(
                    NttForwardParams {
                        ring: p_ring.clone(),
                    },
                    NttForwardPayload {
                        polynomial: &rhs_pair.primary,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .ntt_polynomial,
        );
        r_q_ntt.push(
            ring_cap
                .ntt_forward(
                    NttForwardParams {
                        ring: q2_ring.clone(),
                    },
                    NttForwardPayload {
                        polynomial: &rhs_pair.auxiliary,
                    },
                )
                .map_err(MlweEnvelopePopError::LatticeRing)?
                .ntt_polynomial,
        );
    }

    let prod_p_ntt = ring_cap
        .ntt_inner_product(
            NttInnerProductParams {
                ring: p_ring.clone(),
            },
            NttInnerProductPayload {
                lhs: &l_p_ntt,
                rhs: &r_p_ntt,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .inner_product;
    let prod_q_ntt = ring_cap
        .ntt_inner_product(
            NttInnerProductParams {
                ring: q2_ring.clone(),
            },
            NttInnerProductPayload {
                lhs: &l_q_ntt,
                rhs: &r_q_ntt,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .inner_product;
    let primary = ring_cap
        .ntt_inverse(
            NttInverseParams {
                ring: p_ring.clone(),
            },
            NttInversePayload {
                ntt_polynomial: &prod_p_ntt,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .polynomial;
    let auxiliary = ring_cap
        .ntt_inverse(
            NttInverseParams {
                ring: q2_ring.clone(),
            },
            NttInversePayload {
                ntt_polynomial: &prod_q_ntt,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .polynomial;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}
