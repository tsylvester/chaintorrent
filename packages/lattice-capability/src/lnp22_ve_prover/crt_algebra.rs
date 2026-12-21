//! Composite CRT `R_q` (`q = p * q_2`) element arithmetic and precomputed NTT inner-product helpers for [`super`].

use crate::abdlop_commitment::{
    AbdlopModulusRing, AbdlopModulusRingSource, AbdlopPolynomialRepresentation, AbdlopRingElement,
    AbdlopRingElementConstructorParams,
};
use crate::ntt_ring::{
    CompositeCrtRingDescriptor, CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtMultiplyParams,
    CrtMultiplyPayload, CrtRingPolynomial, CrtRingPolynomialConstructorParams,
    ILatticeRingCapability, MAX_MODULE_DIMENSION, NttForwardParams, NttForwardPayload,
    NttInnerProductParams, NttInnerProductPayload, NttInverseParams, NttInversePayload,
    NttPolynomial, PrimeRingDescriptor, RING_DEGREE_PRIMARY, RingPolynomial,
    RingPolynomialConstructorParams, SignedPolynomial,
};

use super::interface::Lnp22VeProverError;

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

/// Extracted `(primary, auxiliary)` [`RingPolynomial`] factors of one composite CRT element.
pub(super) struct CrtFactorPair {
    pub(super) primary: RingPolynomial,
    pub(super) auxiliary: RingPolynomial,
}

/// Extracts the underlying [`CompositeCrtRingDescriptor`] from `modulus_ring`.
pub(super) fn extract_crt_ring(
    modulus_ring: &AbdlopModulusRing,
) -> Result<&CompositeCrtRingDescriptor, Lnp22VeProverError> {
    match modulus_ring.source() {
        AbdlopModulusRingSource::CompositeCrt(crt) => Ok(crt),
        AbdlopModulusRingSource::SinglePrime(_) => {
            Err(Lnp22VeProverError::AbdlopConfigurationInvalid)
        }
    }
}

fn make_rp(
    ring: &PrimeRingDescriptor,
    coefficients: Vec<u64>,
) -> Result<RingPolynomial, Lnp22VeProverError> {
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(Lnp22VeProverError::LatticeRing)
}

/// Extracts [`CrtFactorPair`] from `el`.
pub(super) fn extract_crt_pair(
    crt: &CompositeCrtRingDescriptor,
    el: &AbdlopRingElement,
) -> Result<CrtFactorPair, Lnp22VeProverError> {
    let Some(aux_slice) = el.auxiliary_coefficients() else {
        return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
    };
    Ok(CrtFactorPair {
        primary: make_rp(crt.primary_ring(), el.primary_coefficients().to_vec())?,
        auxiliary: make_rp(crt.auxiliary_ring(), aux_slice.to_vec())?,
    })
}

/// Wraps `(primary, auxiliary)` [`RingPolynomial`] factors into an [`AbdlopRingElement`].
pub(super) fn make_crt_element(
    modulus_ring: &AbdlopModulusRing,
    crt: &CompositeCrtRingDescriptor,
    primary: RingPolynomial,
    auxiliary: RingPolynomial,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
        crt_ring: crt.clone(),
        primary,
        auxiliary,
    })
    .map_err(Lnp22VeProverError::LatticeRing)?;
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly)),
    })
    .map_err(Lnp22VeProverError::AbdlopCommitment)
}

/// Constructs an [`AbdlopRingElement`] from canonical `u64` residue vectors modulo `p` and `q_2`.
pub(super) fn crt_from_u64_slices(
    modulus_ring: &AbdlopModulusRing,
    primary_coeffs: Vec<u64>,
    aux_coeffs: Vec<u64>,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let primary = make_rp(crt.primary_ring(), primary_coeffs)?;
    let auxiliary = make_rp(crt.auxiliary_ring(), aux_coeffs)?;
    make_crt_element(modulus_ring, crt, primary, auxiliary)
}

/// Constructs the zero element `0 ∈ R_q`.
pub(super) fn crt_zero(
    modulus_ring: &AbdlopModulusRing,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    crt_from_u64_slices(
        modulus_ring,
        vec![0_u64; RING_DEGREE_PRIMARY],
        vec![0_u64; RING_DEGREE_PRIMARY],
    )
}

/// Embeds `poly` into composite CRT `R_q` via `ILatticeRingCapability::crt_embed_signed`.
pub(super) fn crt_embed_signed<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    poly: &SignedPolynomial,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let crt_poly = ring_cap
        .crt_embed_signed(
            CrtEmbedSignedParams {
                crt_ring: crt.clone(),
            },
            CrtEmbedSignedPayload { polynomial: poly },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .crt_polynomial;
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly)),
    })
    .map_err(Lnp22VeProverError::AbdlopCommitment)
}

fn map_crt_binary<F>(
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
    op: F,
) -> Result<AbdlopRingElement, Lnp22VeProverError>
where
    F: Fn(u64, u64, u64) -> u64,
{
    let crt = extract_crt_ring(modulus_ring)?;
    let (Some(la), Some(ra)) = (lhs.auxiliary_coefficients(), rhs.auxiliary_coefficients()) else {
        return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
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
pub(super) fn crt_add<R: ILatticeRingCapability>(
    _ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    map_crt_binary(modulus_ring, lhs, rhs, add_mod_u64)
}

/// Evaluates `(lhs - rhs) mod q`.
pub(super) fn crt_sub<R: ILatticeRingCapability>(
    _ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    map_crt_binary(modulus_ring, lhs, rhs, sub_mod_u64)
}

pub(super) fn map_crt_slices<F>(
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
    op: F,
) -> Result<AbdlopRingElement, Lnp22VeProverError>
where
    F: Fn(&[u64], u64) -> Vec<u64>,
{
    let crt = extract_crt_ring(modulus_ring)?;
    let Some(ea) = el.auxiliary_coefficients() else {
        return Err(Lnp22VeProverError::AbdlopConfigurationInvalid);
    };
    let primary = op(el.primary_coefficients(), crt.primary_ring().modulus());
    let auxiliary = op(ea, crt.auxiliary_ring().modulus());
    crt_from_u64_slices(modulus_ring, primary, auxiliary)
}

/// Evaluates `(-el) mod q`.
pub(super) fn crt_neg<R: ILatticeRingCapability>(
    _ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    map_crt_slices(modulus_ring, el, |coeffs, m| {
        coeffs.iter().map(|&a| neg_mod_u64(a, m)).collect()
    })
}

/// Evaluates `(scalar * el) mod q`.
pub(super) fn crt_scale_u128<R: ILatticeRingCapability>(
    _ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
    scalar: u128,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    map_crt_slices(modulus_ring, el, |coeffs, m| {
        let s = u64::try_from(scalar.checked_rem(u128::from(m)).unwrap_or(0)).unwrap_or(0);
        coeffs.iter().map(|&a| mul_mod_u64(a, s, m)).collect()
    })
}

pub(super) fn is_crt_zero(el: &AbdlopRingElement) -> bool {
    el.primary_coefficients().iter().all(|&c| c == 0)
        && el
            .auxiliary_coefficients()
            .is_some_and(|aux| aux.iter().all(|&c| c == 0))
}

/// Evaluates `(lhs * rhs) mod (q, X^{256} + 1)` via `ILatticeRingCapability::crt_multiply`.
pub(super) fn crt_mul<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    if is_crt_zero(lhs) || is_crt_zero(rhs) {
        return crt_zero(modulus_ring);
    }
    let crt = extract_crt_ring(modulus_ring)?;
    let to_crt_poly = |el: &AbdlopRingElement| -> Result<CrtRingPolynomial, Lnp22VeProverError> {
        let pair = extract_crt_pair(crt, el)?;
        CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
            crt_ring: crt.clone(),
            primary: pair.primary,
            auxiliary: pair.auxiliary,
        })
        .map_err(Lnp22VeProverError::LatticeRing)
    };
    let prod_crt = ring_cap
        .crt_multiply(
            CrtMultiplyParams {
                crt_ring: crt.clone(),
            },
            CrtMultiplyPayload {
                lhs: &to_crt_poly(lhs)?,
                rhs: &to_crt_poly(rhs)?,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .product;
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial: AbdlopPolynomialRepresentation::CompositeCrt(Box::new(prod_crt)),
    })
    .map_err(Lnp22VeProverError::AbdlopCommitment)
}

/// Precomputed forward-NTT pair for one composite CRT element.
#[derive(Clone)]
pub(super) struct PrecomputedCrtNttElement {
    primary: NttPolynomial,
    auxiliary: NttPolynomial,
}

fn ntt_forward_crt_element<R: ILatticeRingCapability>(
    ring_cap: &R,
    crt: &CompositeCrtRingDescriptor,
    el: &AbdlopRingElement,
) -> Result<PrecomputedCrtNttElement, Lnp22VeProverError> {
    let pair = extract_crt_pair(crt, el)?;
    let primary = ring_cap
        .ntt_forward(
            NttForwardParams {
                ring: crt.primary_ring().clone(),
            },
            NttForwardPayload {
                polynomial: &pair.primary,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .ntt_polynomial;
    let auxiliary = ring_cap
        .ntt_forward(
            NttForwardParams {
                ring: crt.auxiliary_ring().clone(),
            },
            NttForwardPayload {
                polynomial: &pair.auxiliary,
            },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .ntt_polynomial;
    Ok(PrecomputedCrtNttElement { primary, auxiliary })
}

/// Forward-NTTs a single composite CRT element for repeated multiplications.
pub(super) fn precompute_crt_ntt_element<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    el: &AbdlopRingElement,
) -> Result<PrecomputedCrtNttElement, Lnp22VeProverError> {
    let crt = extract_crt_ring(modulus_ring)?;
    ntt_forward_crt_element(ring_cap, crt, el)
}

/// Multiplies `lhs` by precomputed NTT `rhs` over `R_q` (2 forward NTTs + 2 inverse NTTs).
pub(super) fn crt_mul_precomputed_rhs<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &PrecomputedCrtNttElement,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    let crt = extract_crt_ring(modulus_ring)?;
    let l_ntt = ntt_forward_crt_element(ring_cap, crt, lhs)?;
    finish_ntt_slice_inner_product(
        ring_cap,
        modulus_ring,
        crt,
        std::slice::from_ref(&l_ntt.primary),
        std::slice::from_ref(&rhs.primary),
        std::slice::from_ref(&l_ntt.auxiliary),
        std::slice::from_ref(&rhs.auxiliary),
    )
}

/// Precomputed NTT vector across an `AbdlopRingElement` slice: stores contiguous slices for dense vectors
/// (zero-clone inner products) and skips zero entries for sparse vectors to avoid redundant forward NTTs.
pub(super) enum PrecomputedCrtNttVec {
    Dense {
        primary: Vec<NttPolynomial>,
        auxiliary: Vec<NttPolynomial>,
    },
    Sparse {
        entries: Vec<Option<PrecomputedCrtNttElement>>,
    },
}

impl PrecomputedCrtNttVec {
    /// Returns the logical element count.
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Dense { primary, .. } => primary.len(),
            Self::Sparse { entries } => entries.len(),
        }
    }
}

/// Forward-NTTs every non-zero element of `elems` once, producing a zero-clone `Dense` representation when all
/// elements are non-zero and a `Sparse` representation otherwise.
pub(super) fn precompute_crt_ntt_vec<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    elems: &[AbdlopRingElement],
) -> Result<PrecomputedCrtNttVec, Lnp22VeProverError> {
    let crt = extract_crt_ring(modulus_ring)?;
    if elems.iter().all(|el| !is_crt_zero(el)) {
        let mut primary = Vec::with_capacity(elems.len());
        let mut auxiliary = Vec::with_capacity(elems.len());
        for el in elems {
            let ntt = ntt_forward_crt_element(ring_cap, crt, el)?;
            primary.push(ntt.primary);
            auxiliary.push(ntt.auxiliary);
        }
        Ok(PrecomputedCrtNttVec::Dense { primary, auxiliary })
    } else {
        let mut entries = Vec::with_capacity(elems.len());
        for el in elems {
            if is_crt_zero(el) {
                entries.push(None);
            } else {
                entries.push(Some(ntt_forward_crt_element(ring_cap, crt, el)?));
            }
        }
        Ok(PrecomputedCrtNttVec::Sparse { entries })
    }
}

fn ntt_dot_and_inverse<R: ILatticeRingCapability>(
    ring_cap: &R,
    ring: &PrimeRingDescriptor,
    lhs: &[NttPolynomial],
    rhs: &[NttPolynomial],
) -> Result<RingPolynomial, Lnp22VeProverError> {
    let ip = ring_cap
        .ntt_inner_product(
            NttInnerProductParams { ring: ring.clone() },
            NttInnerProductPayload { lhs, rhs },
        )
        .map_err(Lnp22VeProverError::LatticeRing)?
        .inner_product;
    ring_cap
        .ntt_inverse(
            NttInverseParams { ring: ring.clone() },
            NttInversePayload {
                ntt_polynomial: &ip,
            },
        )
        .map(|ok| ok.polynomial)
        .map_err(Lnp22VeProverError::LatticeRing)
}

/// Evaluates `∑_k lp_slice[k] * rp_slice[k]` and `∑_k la_slice[k] * ra_slice[k]` chunked by `MAX_MODULE_DIMENSION`.
fn finish_ntt_slice_inner_product<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    crt: &CompositeCrtRingDescriptor,
    lp_slice: &[NttPolynomial],
    rp_slice: &[NttPolynomial],
    la_slice: &[NttPolynomial],
    ra_slice: &[NttPolynomial],
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    if lp_slice.is_empty() {
        return crt_zero(modulus_ring);
    }
    let total = lp_slice.len();
    let mut acc_opt: Option<AbdlopRingElement> = None;
    let mut start: usize = 0;
    while start < total {
        let end = start.saturating_add(MAX_MODULE_DIMENSION).min(total);
        let primary = ntt_dot_and_inverse(
            ring_cap,
            crt.primary_ring(),
            &lp_slice[start..end],
            &rp_slice[start..end],
        )?;
        let auxiliary = ntt_dot_and_inverse(
            ring_cap,
            crt.auxiliary_ring(),
            &la_slice[start..end],
            &ra_slice[start..end],
        )?;
        let chunk_el = make_crt_element(modulus_ring, crt, primary, auxiliary)?;
        acc_opt = match acc_opt {
            None => Some(chunk_el),
            Some(prev) => Some(crt_add(ring_cap, modulus_ring, &prev, &chunk_el)?),
        };
        start = end;
    }
    match acc_opt {
        Some(el) => Ok(el),
        None => crt_zero(modulus_ring),
    }
}

/// Evaluates `∑_{k ∈ range} lhs[k] * rhs[k] mod q` over precomputed NTT vectors (zero-clone when both are `Dense`,
/// skipping zero pairs when either is `Sparse`).
pub(super) fn crt_inner_product_precomputed_range<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &PrecomputedCrtNttVec,
    rhs: &PrecomputedCrtNttVec,
    range: std::ops::Range<usize>,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    if range.start >= range.end {
        return crt_zero(modulus_ring);
    }
    if range.end > lhs.len() {
        return Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: range.end,
            actual_length: lhs.len(),
        });
    }
    if range.end > rhs.len() {
        return Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: range.end,
            actual_length: rhs.len(),
        });
    }
    let crt = extract_crt_ring(modulus_ring)?;
    if let (
        PrecomputedCrtNttVec::Dense {
            primary: lp,
            auxiliary: la,
        },
        PrecomputedCrtNttVec::Dense {
            primary: rp,
            auxiliary: ra,
        },
    ) = (lhs, rhs)
    {
        return finish_ntt_slice_inner_product(
            ring_cap,
            modulus_ring,
            crt,
            &lp[range.clone()],
            &rp[range.clone()],
            &la[range.clone()],
            &ra[range],
        );
    }

    struct BorrowedNttPair<'a> {
        primary: &'a NttPolynomial,
        auxiliary: &'a NttPolynomial,
    }
    fn get_at(vec: &PrecomputedCrtNttVec, idx: usize) -> Option<BorrowedNttPair<'_>> {
        match vec {
            PrecomputedCrtNttVec::Dense { primary, auxiliary } => Some(BorrowedNttPair {
                primary: &primary[idx],
                auxiliary: &auxiliary[idx],
            }),
            PrecomputedCrtNttVec::Sparse { entries } => {
                entries[idx].as_ref().map(|pair| BorrowedNttPair {
                    primary: &pair.primary,
                    auxiliary: &pair.auxiliary,
                })
            }
        }
    }
    let mut lp_v = Vec::new();
    let mut rp_v = Vec::new();
    let mut la_v = Vec::new();
    let mut ra_v = Vec::new();
    for idx in range {
        if let (Some(lhs_ntt), Some(rhs_ntt)) = (get_at(lhs, idx), get_at(rhs, idx)) {
            lp_v.push(lhs_ntt.primary.clone());
            rp_v.push(rhs_ntt.primary.clone());
            la_v.push(lhs_ntt.auxiliary.clone());
            ra_v.push(rhs_ntt.auxiliary.clone());
        }
    }
    finish_ntt_slice_inner_product(ring_cap, modulus_ring, crt, &lp_v, &rp_v, &la_v, &ra_v)
}

/// Evaluates `∑_k lhs[k] * rhs[k] mod q` reusing precomputed NTT factors for `rhs`, skipping zero entries.
pub(super) fn crt_inner_product_precomputed_rhs<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &[AbdlopRingElement],
    rhs: &PrecomputedCrtNttVec,
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    if lhs.len() != rhs.len() {
        return Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: lhs.len(),
            actual_length: rhs.len(),
        });
    }
    let lhs_ntt = precompute_crt_ntt_vec(ring_cap, modulus_ring, lhs)?;
    crt_inner_product_precomputed_range(ring_cap, modulus_ring, &lhs_ntt, rhs, 0..lhs.len())
}

/// Evaluates `∑_k lhs[k] * rhs[k] mod q` via batched NTT inner products across non-zero pairs.
pub(super) fn crt_inner_product<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &[AbdlopRingElement],
    rhs: &[AbdlopRingElement],
) -> Result<AbdlopRingElement, Lnp22VeProverError> {
    if lhs.len() != rhs.len() {
        return Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: lhs.len(),
            actual_length: rhs.len(),
        });
    }
    let rhs_ntt = precompute_crt_ntt_vec(ring_cap, modulus_ring, rhs)?;
    crt_inner_product_precomputed_rhs(ring_cap, modulus_ring, lhs, &rhs_ntt)
}
