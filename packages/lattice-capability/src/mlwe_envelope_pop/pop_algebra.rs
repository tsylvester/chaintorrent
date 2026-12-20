//! Composite CRT `AbdlopRingElement` operations for `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession.

use crate::abdlop_commitment::{
    AbdlopModulusRing, AbdlopModulusRingSource, AbdlopPolynomialRepresentation, AbdlopRingElement,
    AbdlopRingElementConstructorParams,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptor, CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtRingPolynomial,
    CrtRingPolynomialConstructorParams, ILatticeRingCapability, NttForwardParams,
    NttForwardPayload, NttInnerProductParams, NttInnerProductPayload, NttInverseParams,
    NttInversePayload, NttPolynomial, PrimeRingDescriptor, RING_DEGREE_PRIMARY, RingAddModParams,
    RingAddModPayload, RingConjugateAutomorphismParams, RingConjugateAutomorphismPayload,
    RingNegModParams, RingNegModPayload, RingPolynomial, RingPolynomialConstructorParams,
    RingScaleModParams, RingScaleModPayload, RingSubModParams, RingSubModPayload, SignedPolynomial,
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

pub(super) fn crt_embed_signed_slice<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    polys: &[SignedPolynomial],
) -> Result<Vec<AbdlopRingElement>, MlweEnvelopePopError> {
    let mut out = Vec::with_capacity(polys.len());
    for poly in polys {
        out.push(crt_embed_signed(ring_cap, modulus_ring, poly)?);
    }
    Ok(out)
}

fn map_unary_crt_element<F>(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
    op: F,
) -> Result<AbdlopRingElement, MlweEnvelopePopError>
where
    F: Fn(&PrimeRingDescriptor, &RingPolynomial) -> Result<RingPolynomial, MlweEnvelopePopError>,
{
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let pair = extract_crt_pair(crt, el)?;
    let primary = op(crt.primary_ring(), &pair.primary)?;
    let auxiliary = op(crt.auxiliary_ring(), &pair.auxiliary)?;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

fn map_binary_crt_elements<F>(
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
    op: F,
) -> Result<AbdlopRingElement, MlweEnvelopePopError>
where
    F: Fn(
        &PrimeRingDescriptor,
        &RingPolynomial,
        &RingPolynomial,
    ) -> Result<RingPolynomial, MlweEnvelopePopError>,
{
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let lhs_pair = extract_crt_pair(crt, lhs)?;
    let rhs_pair = extract_crt_pair(crt, rhs)?;
    let primary = op(crt.primary_ring(), &lhs_pair.primary, &rhs_pair.primary)?;
    let auxiliary = op(
        crt.auxiliary_ring(),
        &lhs_pair.auxiliary,
        &rhs_pair.auxiliary,
    )?;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

pub(super) fn crt_add<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    map_binary_crt_elements(modulus_ring, lhs, rhs, |ring, a, b| {
        ring_cap
            .add_mod(
                RingAddModParams { ring: ring.clone() },
                RingAddModPayload { lhs: a, rhs: b },
            )
            .map(|ok| ok.sum)
            .map_err(MlweEnvelopePopError::LatticeRing)
    })
}

pub(super) fn crt_sub<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    map_binary_crt_elements(modulus_ring, lhs, rhs, |ring, a, b| {
        ring_cap
            .sub_mod(
                RingSubModParams { ring: ring.clone() },
                RingSubModPayload { lhs: a, rhs: b },
            )
            .map(|ok| ok.difference)
            .map_err(MlweEnvelopePopError::LatticeRing)
    })
}

pub(super) fn crt_neg<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    map_unary_crt_element(modulus_ring, el, |ring, poly| {
        ring_cap
            .neg_mod(
                RingNegModParams { ring: ring.clone() },
                RingNegModPayload { polynomial: poly },
            )
            .map(|ok| ok.negated)
            .map_err(MlweEnvelopePopError::LatticeRing)
    })
}

pub(super) fn crt_scale_u128<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
    scalar: u128,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    map_unary_crt_element(modulus_ring, el, |ring, poly| {
        let s =
            u64::try_from(scalar.checked_rem(u128::from(ring.modulus())).unwrap_or(0)).unwrap_or(0);
        ring_cap
            .scale_mod(
                RingScaleModParams {
                    ring: ring.clone(),
                    scalar: s,
                },
                RingScaleModPayload { polynomial: poly },
            )
            .map(|ok| ok.scaled)
            .map_err(MlweEnvelopePopError::LatticeRing)
    })
}

/// Precomputed composite CRT `(primary, auxiliary)` NTT pair for one [`AbdlopRingElement`].
#[derive(Clone)]
pub(super) struct CrtNttPair {
    pub(super) primary: NttPolynomial,
    pub(super) auxiliary: NttPolynomial,
}

/// Precomputed composite CRT `(primary, auxiliary)` NTT vectors for zero-copy `ntt_inner_product` calls.
#[derive(Clone)]
pub(super) struct CrtNttVec {
    pub(super) primary: Vec<NttPolynomial>,
    pub(super) auxiliary: Vec<NttPolynomial>,
}

fn forward_ntt_prime<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
) -> Result<NttPolynomial, MlweEnvelopePopError> {
    ring_cap
        .ntt_forward(
            NttForwardParams { ring: ring.clone() },
            NttForwardPayload { polynomial: poly },
        )
        .map(|ok| ok.ntt_polynomial)
        .map_err(MlweEnvelopePopError::LatticeRing)
}

pub(super) fn crt_to_ntt<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<CrtNttPair, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let pair = extract_crt_pair(crt, el)?;
    Ok(CrtNttPair {
        primary: forward_ntt_prime(ring_cap, crt.primary_ring(), &pair.primary)?,
        auxiliary: forward_ntt_prime(ring_cap, crt.auxiliary_ring(), &pair.auxiliary)?,
    })
}

pub(super) fn crt_slice_to_ntt_vec<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    els: &[AbdlopRingElement],
) -> Result<CrtNttVec, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let mut primary = Vec::with_capacity(els.len());
    let mut auxiliary = Vec::with_capacity(els.len());
    for el in els {
        let pair = extract_crt_pair(crt, el)?;
        primary.push(forward_ntt_prime(
            ring_cap,
            crt.primary_ring(),
            &pair.primary,
        )?);
        auxiliary.push(forward_ntt_prime(
            ring_cap,
            crt.auxiliary_ring(),
            &pair.auxiliary,
        )?);
    }
    Ok(CrtNttVec { primary, auxiliary })
}

pub(super) fn crt_from_ntt<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    ntt: &CrtNttPair,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let primary = ring_cap
        .ntt_inverse(
            NttInverseParams {
                ring: crt.primary_ring().clone(),
            },
            NttInversePayload {
                ntt_polynomial: &ntt.primary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .polynomial;
    let auxiliary = ring_cap
        .ntt_inverse(
            NttInverseParams {
                ring: crt.auxiliary_ring().clone(),
            },
            NttInversePayload {
                ntt_polynomial: &ntt.auxiliary,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .polynomial;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

pub(super) fn crt_ntt_slice_inner_product_ntt<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs_p: &[NttPolynomial],
    lhs_q: &[NttPolynomial],
    rhs_p: &[NttPolynomial],
    rhs_q: &[NttPolynomial],
) -> Result<CrtNttPair, MlweEnvelopePopError> {
    let crt = extract_pop_crt_ring(modulus_ring)?;
    let primary = ring_cap
        .ntt_inner_product(
            NttInnerProductParams {
                ring: crt.primary_ring().clone(),
            },
            NttInnerProductPayload {
                lhs: lhs_p,
                rhs: rhs_p,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .inner_product;
    let auxiliary = ring_cap
        .ntt_inner_product(
            NttInnerProductParams {
                ring: crt.auxiliary_ring().clone(),
            },
            NttInnerProductPayload {
                lhs: lhs_q,
                rhs: rhs_q,
            },
        )
        .map_err(MlweEnvelopePopError::LatticeRing)?
        .inner_product;
    Ok(CrtNttPair { primary, auxiliary })
}

pub(super) fn crt_ntt_slice_inner_product<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs_p: &[NttPolynomial],
    lhs_q: &[NttPolynomial],
    rhs_p: &[NttPolynomial],
    rhs_q: &[NttPolynomial],
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    if lhs_p.is_empty()
        || lhs_p.len() != rhs_p.len()
        || lhs_q.len() != lhs_p.len()
        || rhs_q.len() != rhs_p.len()
    {
        return crt_zero(modulus_ring);
    }
    let prod_ntt =
        crt_ntt_slice_inner_product_ntt(ring_cap, modulus_ring, lhs_p, lhs_q, rhs_p, rhs_q)?;
    crt_from_ntt(ring_cap, modulus_ring, &prod_ntt)
}

pub(super) fn crt_ntt_mul_ntt<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &CrtNttPair,
    rhs: &CrtNttPair,
) -> Result<CrtNttPair, MlweEnvelopePopError> {
    crt_ntt_slice_inner_product_ntt(
        ring_cap,
        modulus_ring,
        std::slice::from_ref(&lhs.primary),
        std::slice::from_ref(&lhs.auxiliary),
        std::slice::from_ref(&rhs.primary),
        std::slice::from_ref(&rhs.auxiliary),
    )
}

pub(super) fn crt_ntt_mul<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &CrtNttPair,
    rhs: &CrtNttPair,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let prod_ntt = crt_ntt_mul_ntt(ring_cap, modulus_ring, lhs, rhs)?;
    crt_from_ntt(ring_cap, modulus_ring, &prod_ntt)
}

pub(super) fn crt_ntt_mul_element<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs_ntt: &CrtNttPair,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    let rhs_ntt = crt_to_ntt(ring_cap, modulus_ring, rhs)?;
    crt_ntt_mul(ring_cap, modulus_ring, lhs_ntt, &rhs_ntt)
}

pub(super) fn crt_conjugate<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, MlweEnvelopePopError> {
    map_unary_crt_element(modulus_ring, el, |ring, poly| {
        ring_cap
            .conjugate_automorphism(
                RingConjugateAutomorphismParams { ring: ring.clone() },
                RingConjugateAutomorphismPayload { polynomial: poly },
            )
            .map(|ok| ok.conjugated)
            .map_err(MlweEnvelopePopError::LatticeRing)
    })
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
    map_unary_crt_element(modulus_ring, el, |ring, poly| {
        trace_prime(ring_cap, ring, poly)
    })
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
    map_unary_crt_element(modulus_ring, el, shift_x128_prime)
}
