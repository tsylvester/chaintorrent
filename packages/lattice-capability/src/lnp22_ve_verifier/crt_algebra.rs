//! Pure-integer checked composite CRT `R_q` (`q = p * q_2`) element arithmetic, precomputed NTT inner products,
//! `u64le` transcript serialization, and exact-norm power-weight synthesis for [`super`].

use crate::abdlop_commitment::{
    AbdlopModulusRing, AbdlopModulusRingSource, AbdlopPolynomialRepresentation, AbdlopRingElement,
    AbdlopRingElementConstructorParams,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptor, CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtMultiplyParams,
    CrtMultiplyPayload, CrtRingPolynomial, CrtRingPolynomialConstructorParams,
    ILatticeRingCapability, MAX_MODULE_DIMENSION, NttForwardParams, NttForwardPayload,
    NttInnerProductParams, NttInnerProductPayload, NttInverseParams, NttInversePayload,
    NttPolynomial, PackU64LeCoeffsParams, PackU64LeCoeffsPayload, PrimeRingDescriptor,
    RING_DEGREE_PRIMARY, RingPolynomial, RingPolynomialConstructorParams, SignedPolynomial,
};

use super::interface::Lnp22VeVerifierError;

#[inline]
pub(super) fn add_mod_u64(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    let sum = lhs.wrapping_add(rhs);
    sum.checked_sub(modulus).unwrap_or(sum)
}

#[inline]
pub(super) fn sub_mod_u64(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    if lhs >= rhs {
        lhs.wrapping_sub(rhs)
    } else {
        lhs.wrapping_add(modulus).wrapping_sub(rhs)
    }
}

#[inline]
pub(super) fn neg_mod_u64(val: u64, modulus: u64) -> u64 {
    if val == 0 {
        0
    } else {
        modulus.wrapping_sub(val)
    }
}

#[inline]
pub(super) fn mul_mod_u64(lhs: u64, rhs: u64, modulus: u64) -> u64 {
    u64::try_from(
        u128::from(lhs)
            .wrapping_mul(u128::from(rhs))
            .checked_rem(u128::from(modulus))
            .unwrap_or(0),
    )
    .unwrap_or(0)
}

/// Extracts the underlying [`CompositeCrtRingDescriptor`] from `modulus_ring`.
pub(super) fn extract_crt_ring(
    modulus_ring: &AbdlopModulusRing,
) -> Result<&CompositeCrtRingDescriptor, Lnp22VeVerifierError> {
    match modulus_ring.source() {
        AbdlopModulusRingSource::CompositeCrt(crt) => Ok(crt),
        AbdlopModulusRingSource::SinglePrime(_) => Err(Lnp22VeVerifierError::ParameterSetMismatch),
    }
}

fn make_rp(
    ring: &PrimeRingDescriptor,
    coefficients: Vec<u64>,
) -> Result<RingPolynomial, Lnp22VeVerifierError> {
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(Lnp22VeVerifierError::LatticeRing)
}

fn wrap_crt_ring_poly(
    modulus_ring: &AbdlopModulusRing,
    crt_poly: CrtRingPolynomial,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly)),
    })
    .map_err(Lnp22VeVerifierError::AbdlopCommitment)
}

fn to_crt_ring_poly(
    crt: &CompositeCrtRingDescriptor,
    el: &AbdlopRingElement,
) -> Result<CrtRingPolynomial, Lnp22VeVerifierError> {
    let Some(aux_slice) = el.auxiliary_coefficients() else {
        return Err(Lnp22VeVerifierError::ParameterSetMismatch);
    };
    CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
        crt_ring: crt.clone(),
        primary: make_rp(crt.primary_ring(), el.primary_coefficients().to_vec())?,
        auxiliary: make_rp(crt.auxiliary_ring(), aux_slice.to_vec())?,
    })
    .map_err(Lnp22VeVerifierError::LatticeRing)
}

/// Wraps `(primary, auxiliary)` [`RingPolynomial`] factors into an [`AbdlopRingElement`].
pub(super) fn make_crt_element(
    modulus_ring: &AbdlopModulusRing,
    crt: &CompositeCrtRingDescriptor,
    primary: RingPolynomial,
    auxiliary: RingPolynomial,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
        crt_ring: crt.clone(),
        primary,
        auxiliary,
    })
    .map_err(Lnp22VeVerifierError::LatticeRing)?;
    wrap_crt_ring_poly(modulus_ring, crt_poly)
}

/// Constructs an [`AbdlopRingElement`] from canonical `u64` residue slices modulo `p` and `q_2`.
pub(super) fn crt_from_u64_slices(
    modulus_ring: &AbdlopModulusRing,
    primary_coeffs: Vec<u64>,
    aux_coeffs: Vec<u64>,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let primary = make_rp(crt.primary_ring(), primary_coeffs)?;
    let auxiliary = make_rp(crt.auxiliary_ring(), aux_coeffs)?;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

/// Constructs the zero element `0 ∈ R_q`.
pub(super) fn crt_zero(
    modulus_ring: &AbdlopModulusRing,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    crt_from_u64_slices(
        modulus_ring,
        vec![0_u64; RING_DEGREE_PRIMARY],
        vec![0_u64; RING_DEGREE_PRIMARY],
    )
}

/// Returns `true` iff every primary and auxiliary coefficient of `el` equals `0`.
pub(super) fn is_crt_zero(el: &AbdlopRingElement) -> bool {
    el.primary_coefficients().iter().all(|&c| c == 0)
        && el
            .auxiliary_coefficients()
            .is_none_or(|aux| aux.iter().all(|&c| c == 0))
}

/// Embeds `poly` into composite CRT `R_q` via `ILatticeRingCapability::crt_embed_signed`.
pub(super) fn crt_embed_signed<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    poly: &SignedPolynomial,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let crt_poly = ring_cap
        .crt_embed_signed(
            CrtEmbedSignedParams {
                crt_ring: crt.clone(),
            },
            CrtEmbedSignedPayload { polynomial: poly },
        )
        .map_err(Lnp22VeVerifierError::LatticeRing)?
        .crt_polynomial;
    wrap_crt_ring_poly(modulus_ring, crt_poly)
}

fn map_crt_binary<F>(
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
    op: F,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError>
where
    F: Fn(u64, u64, u64) -> u64,
{
    let crt = extract_crt_ring(modulus_ring)?;
    let (Some(la), Some(ra)) = (lhs.auxiliary_coefficients(), rhs.auxiliary_coefficients()) else {
        return Err(Lnp22VeVerifierError::ParameterSetMismatch);
    };
    let p = crt.primary_ring().modulus();
    let q2 = crt.auxiliary_ring().modulus();
    let primary = lhs
        .primary_coefficients()
        .iter()
        .zip(rhs.primary_coefficients().iter())
        .map(|(&a, &b)| op(a, b, p))
        .collect();
    let auxiliary = la
        .iter()
        .zip(ra.iter())
        .map(|(&a, &b)| op(a, b, q2))
        .collect();
    crt_from_u64_slices(modulus_ring, primary, auxiliary)
}

/// Evaluates `(lhs + rhs) mod q`.
pub(super) fn crt_add(
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    map_crt_binary(modulus_ring, lhs, rhs, add_mod_u64)
}

/// Evaluates `(lhs - rhs) mod q`.
pub(super) fn crt_sub(
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    map_crt_binary(modulus_ring, lhs, rhs, sub_mod_u64)
}

pub(super) fn map_crt_slices<F>(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
    op: F,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError>
where
    F: Fn(&[u64], u64) -> Vec<u64>,
{
    let crt = extract_crt_ring(modulus_ring)?;
    let Some(ea) = el.auxiliary_coefficients() else {
        return Err(Lnp22VeVerifierError::ParameterSetMismatch);
    };
    let primary = op(el.primary_coefficients(), crt.primary_ring().modulus());
    let auxiliary = op(ea, crt.auxiliary_ring().modulus());
    crt_from_u64_slices(modulus_ring, primary, auxiliary)
}

/// Evaluates `(scalar * el) mod q`.
pub(super) fn crt_scale_u128(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
    scalar: u128,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    map_crt_slices(modulus_ring, el, |coeffs, m| {
        let s = u64::try_from(scalar.checked_rem(u128::from(m)).unwrap_or(0)).unwrap_or(0);
        coeffs.iter().map(|&a| mul_mod_u64(a, s, m)).collect()
    })
}

/// Evaluates `σ_{-1}(el) mod q`.
pub(super) fn crt_conjugate(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    map_crt_slices(modulus_ring, el, |coeffs, modulus| {
        let mut out = vec![0_u64; RING_DEGREE_PRIMARY];
        if let Some(&c0) = coeffs.first() {
            out[0] = c0;
        }
        for (k, slot) in out.iter_mut().enumerate().skip(1) {
            let src = coeffs
                .get(RING_DEGREE_PRIMARY.saturating_sub(k))
                .copied()
                .unwrap_or(0);
            *slot = neg_mod_u64(src, modulus);
        }
        out
    })
}

/// Evaluates `Tr(el) = 2^{-1} * (el + σ_{-1}(el)) mod q` (`E77` Lemma 4.7).
pub(super) fn crt_trace(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    map_crt_slices(modulus_ring, el, |coeffs, modulus| {
        let inv2 = modulus.saturating_add(1).wrapping_shr(1);
        let mut out = vec![0_u64; RING_DEGREE_PRIMARY];
        if let Some(&c0) = coeffs.first() {
            out[0] = c0;
        }
        for (k, slot) in out.iter_mut().enumerate().skip(1) {
            let a = coeffs.get(k).copied().unwrap_or(0);
            let b = coeffs
                .get(RING_DEGREE_PRIMARY.saturating_sub(k))
                .copied()
                .unwrap_or(0);
            *slot = mul_mod_u64(sub_mod_u64(a, b, modulus), inv2, modulus);
        }
        out
    })
}

/// Multiplies `el` by `X^{128} mod (X^{256} + 1, q)`.
pub(super) fn crt_shift_x128(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    map_crt_slices(modulus_ring, el, |coeffs, modulus| {
        let half = RING_DEGREE_PRIMARY.wrapping_shr(1);
        let mut out = vec![0_u64; RING_DEGREE_PRIMARY];
        for idx in 0..half {
            let low = coeffs.get(idx).copied().unwrap_or(0);
            let high = coeffs.get(idx.saturating_add(half)).copied().unwrap_or(0);
            if let Some(slot_hi) = out.get_mut(idx.saturating_add(half)) {
                *slot_hi = low;
            }
            if let Some(slot_lo) = out.get_mut(idx) {
                *slot_lo = neg_mod_u64(high, modulus);
            }
        }
        out
    })
}

/// Multiplies two composite CRT `R_q` elements via `ILatticeRingCapability::crt_multiply`.
pub(super) fn crt_mul<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let lhs_crt = to_crt_ring_poly(crt, lhs)?;
    let rhs_crt = to_crt_ring_poly(crt, rhs)?;
    let prod = ring_cap
        .crt_multiply(
            CrtMultiplyParams {
                crt_ring: crt.clone(),
            },
            CrtMultiplyPayload {
                lhs: &lhs_crt,
                rhs: &rhs_crt,
            },
        )
        .map_err(Lnp22VeVerifierError::LatticeRing)?
        .product;
    wrap_crt_ring_poly(modulus_ring, prod)
}

/// Precomputed forward-NTT composite CRT element pair.
pub(super) struct PrecomputedCrtNttElement {
    pub(super) primary: NttPolynomial,
    pub(super) auxiliary: NttPolynomial,
}

/// Precomputed forward-NTT vector of composite CRT elements.
pub(super) struct PrecomputedCrtNttVec {
    pub(super) primary: Vec<NttPolynomial>,
    pub(super) auxiliary: Vec<NttPolynomial>,
}

fn ntt_forward_prime<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    polynomial: &RingPolynomial,
) -> Result<NttPolynomial, Lnp22VeVerifierError> {
    ring_cap
        .ntt_forward(
            NttForwardParams { ring: ring.clone() },
            NttForwardPayload { polynomial },
        )
        .map(|ok| ok.ntt_polynomial)
        .map_err(Lnp22VeVerifierError::LatticeRing)
}

/// Forward-NTTs a single composite CRT `AbdlopRingElement`.
pub(super) fn precompute_crt_ntt_element<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<PrecomputedCrtNttElement, Lnp22VeVerifierError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let crt_poly = to_crt_ring_poly(crt, el)?;
    Ok(PrecomputedCrtNttElement {
        primary: ntt_forward_prime(ring_cap, crt.primary_ring(), crt_poly.primary())?,
        auxiliary: ntt_forward_prime(ring_cap, crt.auxiliary_ring(), crt_poly.auxiliary())?,
    })
}

/// Multiplies `lhs` by precomputed forward-NTT `rhs_ntt` over composite CRT `R_q`.
pub(super) fn crt_mul_precomputed_rhs<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs_ntt: &PrecomputedCrtNttElement,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let lhs_ntt = precompute_crt_ntt_element(ring_cap, modulus_ring, lhs)?;
    let p_poly = ntt_inner_product_chunked(
        ring_cap,
        crt.primary_ring(),
        std::slice::from_ref(&lhs_ntt.primary),
        std::slice::from_ref(&rhs_ntt.primary),
    )?;
    let q_poly = ntt_inner_product_chunked(
        ring_cap,
        crt.auxiliary_ring(),
        std::slice::from_ref(&lhs_ntt.auxiliary),
        std::slice::from_ref(&rhs_ntt.auxiliary),
    )?;
    make_crt_element(modulus_ring, crt, p_poly, q_poly)
}

/// Forward-NTTs every element of `elems` into [`PrecomputedCrtNttVec`].
pub(super) fn precompute_crt_ntt_vec<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    elems: &[AbdlopRingElement],
) -> Result<PrecomputedCrtNttVec, Lnp22VeVerifierError> {
    let mut primary = Vec::with_capacity(elems.len());
    let mut auxiliary = Vec::with_capacity(elems.len());
    for el in elems {
        let pair = precompute_crt_ntt_element(ring_cap, modulus_ring, el)?;
        primary.push(pair.primary);
        auxiliary.push(pair.auxiliary);
    }
    Ok(PrecomputedCrtNttVec { primary, auxiliary })
}

fn ntt_inner_product_chunked<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    lhs: &[NttPolynomial],
    rhs: &[NttPolynomial],
) -> Result<RingPolynomial, Lnp22VeVerifierError> {
    if lhs.is_empty() {
        return make_rp(ring, vec![0_u64; RING_DEGREE_PRIMARY]);
    }
    let mut acc_poly: Option<RingPolynomial> = None;
    let mut offset: usize = 0;
    while offset < lhs.len() {
        let end = offset.saturating_add(MAX_MODULE_DIMENSION).min(lhs.len());
        let l_slice = lhs
            .get(offset..end)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let r_slice = rhs
            .get(offset..end)
            .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
        let ip = ring_cap
            .ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: l_slice,
                    rhs: r_slice,
                },
            )
            .map_err(Lnp22VeVerifierError::LatticeRing)?
            .inner_product;
        let part = ring_cap
            .ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &ip,
                },
            )
            .map_err(Lnp22VeVerifierError::LatticeRing)?
            .polynomial;
        acc_poly = Some(match acc_poly {
            None => part,
            Some(prev) => {
                let m = ring.modulus();
                let summed = prev
                    .coefficients()
                    .iter()
                    .zip(part.coefficients().iter())
                    .map(|(&a, &b)| add_mod_u64(a, b, m))
                    .collect();
                make_rp(ring, summed)?
            }
        });
        offset = end;
    }
    acc_poly.ok_or(Lnp22VeVerifierError::ParameterSetMismatch)
}

/// Evaluates `∑ lhs[i] * rhs[i] mod q` over `range` of two [`PrecomputedCrtNttVec`]s.
pub(super) fn crt_inner_product_precomputed_range<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &PrecomputedCrtNttVec,
    rhs: &PrecomputedCrtNttVec,
    range: std::ops::Range<usize>,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let lp = lhs
        .primary
        .get(range.clone())
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let rp = rhs
        .primary
        .get(range.clone())
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let lq = lhs
        .auxiliary
        .get(range.clone())
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let rq = rhs
        .auxiliary
        .get(range)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    let p_poly = ntt_inner_product_chunked(ring_cap, crt.primary_ring(), lp, rp)?;
    let q_poly = ntt_inner_product_chunked(ring_cap, crt.auxiliary_ring(), lq, rq)?;
    make_crt_element(modulus_ring, crt, p_poly, q_poly)
}

/// Evaluates `∑ lhs[i] * rhs_ntt[i] mod q` with precomputed forward-NTT `rhs_ntt`.
pub(super) fn crt_inner_product_precomputed_rhs<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &[AbdlopRingElement],
    rhs_ntt: &PrecomputedCrtNttVec,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    let lhs_ntt = precompute_crt_ntt_vec(ring_cap, modulus_ring, lhs)?;
    crt_inner_product_precomputed_range(ring_cap, modulus_ring, &lhs_ntt, rhs_ntt, 0..lhs.len())
}

/// Evaluates `∑ lhs[i] * rhs[i] mod q` over two equal-length composite CRT slices.
pub(super) fn crt_inner_product<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &[AbdlopRingElement],
    rhs: &[AbdlopRingElement],
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    if lhs.len() != rhs.len() {
        return Err(Lnp22VeVerifierError::ParameterSetMismatch);
    }
    if lhs.is_empty() {
        return crt_zero(modulus_ring);
    }
    let lhs_ntt = precompute_crt_ntt_vec(ring_cap, modulus_ring, lhs)?;
    let rhs_ntt = precompute_crt_ntt_vec(ring_cap, modulus_ring, rhs)?;
    crt_inner_product_precomputed_range(ring_cap, modulus_ring, &lhs_ntt, &rhs_ntt, 0..lhs.len())
}

fn pack_prime_u64le<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    polynomial: &RingPolynomial,
    out: &mut Vec<u8>,
) -> Result<(), Lnp22VeVerifierError> {
    let packed = ring_cap
        .pack_u64le_coeffs(
            PackU64LeCoeffsParams { ring: ring.clone() },
            PackU64LeCoeffsPayload { polynomial },
        )
        .map_err(Lnp22VeVerifierError::LatticeRing)?
        .packed;
    out.extend_from_slice(packed.le_bytes());
    Ok(())
}

/// Packs composite CRT elements into canonical `u64le` primary + auxiliary slices matching `lnp22_ve_prover`.
pub(super) fn pack_crt_elements_u64le<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    elems: &[AbdlopRingElement],
    out: &mut Vec<u8>,
) -> Result<(), Lnp22VeVerifierError> {
    let crt = extract_crt_ring(modulus_ring)?;
    for el in elems {
        let crt_poly = to_crt_ring_poly(crt, el)?;
        pack_prime_u64le(ring_cap, crt.primary_ring(), crt_poly.primary(), out)?;
        pack_prime_u64le(ring_cap, crt.auxiliary_ring(), crt_poly.auxiliary(), out)?;
    }
    Ok(())
}

fn mod_power_weight_u64(weight: u128, modulus: u128) -> Result<u64, Lnp22VeVerifierError> {
    let rem = weight
        .checked_rem(modulus)
        .ok_or(Lnp22VeVerifierError::ParameterSetMismatch)?;
    u64::try_from(rem).map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)
}

/// Synthesizes `p_i = ∑_{j=0}^{bit_width - 1} 2^j X^j ∈ R_q` matching `decompose_exact_l2_norm_slack`.
pub(super) fn compute_power_weights_element(
    modulus_ring: &AbdlopModulusRing,
    bound_squared: u128,
) -> Result<AbdlopRingElement, Lnp22VeVerifierError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let p = u128::from(crt.primary_ring().modulus());
    let q2 = u128::from(crt.auxiliary_ring().modulus());
    let bit_width = u128::BITS
        .saturating_sub(bound_squared.leading_zeros())
        .max(1);
    let required_bits = usize::try_from(bit_width)
        .map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?
        .min(RING_DEGREE_PRIMARY);

    let mut p_coeffs = vec![0_u64; RING_DEGREE_PRIMARY];
    let mut q_coeffs = vec![0_u64; RING_DEGREE_PRIMARY];
    for j in 0..required_bits {
        let shift = u32::try_from(j).map_err(|_| Lnp22VeVerifierError::ParameterSetMismatch)?;
        let weight = 1_u128.wrapping_shl(shift);
        if let Some(sp) = p_coeffs.get_mut(j) {
            *sp = mod_power_weight_u64(weight, p)?;
        }
        if let Some(sq) = q_coeffs.get_mut(j) {
            *sq = mod_power_weight_u64(weight, q2)?;
        }
    }
    crt_from_u64_slices(modulus_ring, p_coeffs, q_coeffs)
}
