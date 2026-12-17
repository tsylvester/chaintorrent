//! Unified `SinglePrime` and `CompositeCrt` `R_q` NTT inner-product, signed embedding, and unbiased `cSHAKE256`
//! rejection-sampling helpers shared across [`super`].

use tiny_keccak::Xof;

use crate::ntt_ring::{
    CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtRingPolynomial,
    CrtRingPolynomialConstructorParams, EmbedSignedParams, EmbedSignedPayload,
    ILatticeRingCapability, NttForwardParams, NttForwardPayload, NttInnerProductParams,
    NttInnerProductPayload, NttInverseParams, NttInversePayload, PrimeRingDescriptor,
    RingPolynomial, RingPolynomialConstructorParams, SignedPolynomial,
};

use super::interface::{
    AbdlopCommitmentError, AbdlopModulusRing, AbdlopModulusRingSource, AbdlopNttElement,
    AbdlopPolynomialRepresentation, AbdlopRingElement, AbdlopRingElementConstructorParams,
};
pub(super) use super::ring_element_ops::{
    add_ring_elements, conjugate_ring_element, element_canonical_residues_u128,
    element_centered_residues_i128, element_from_residues_u128, scale_ring_element_u128,
    sub_ring_elements,
};

/// Draws a single unbiased uniform residue in `0..modulus` (`2 <= modulus < 2^{62}`) from a `cSHAKE256` XOF reader.
pub(super) fn squeeze_unbiased_mod_u64(xof: &mut impl Xof, modulus: u64) -> u64 {
    let bits = u64::BITS.saturating_sub(modulus.leading_zeros());
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        1_u64.wrapping_shl(bits).wrapping_sub(1)
    };
    let mut buf = [0_u8; 8];
    loop {
        xof.squeeze(&mut buf);
        let candidate = u64::from_le_bytes(buf) & mask;
        if candidate < modulus {
            return candidate;
        }
    }
}

/// Draws a uniform `RingPolynomial` over `ring` via unbiased per-coefficient rejection.
fn squeeze_prime_ring_poly(
    xof: &mut impl Xof,
    ring: &PrimeRingDescriptor,
) -> Result<RingPolynomial, AbdlopCommitmentError> {
    let d = ring.degree().degree();
    let p = ring.modulus();
    let mut coefficients = Vec::with_capacity(d);
    for _ in 0..d {
        coefficients.push(squeeze_unbiased_mod_u64(xof, p));
    }
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: ring.clone(),
        coefficients,
    })
    .map_err(AbdlopCommitmentError::LatticeRing)
}

/// Draws a uniform [`AbdlopRingElement`] over `modulus_ring` from a `cSHAKE256` XOF reader.
pub(super) fn squeeze_ring_element(
    xof: &mut impl Xof,
    modulus_ring: &AbdlopModulusRing,
) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
    let polynomial = match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => {
            AbdlopPolynomialRepresentation::SinglePrime(squeeze_prime_ring_poly(xof, ring)?)
        }
        AbdlopModulusRingSource::CompositeCrt(crt_ring) => {
            let primary = squeeze_prime_ring_poly(xof, crt_ring.primary_ring())?;
            let auxiliary = squeeze_prime_ring_poly(xof, crt_ring.auxiliary_ring())?;
            let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                crt_ring: crt_ring.clone(),
                primary,
                auxiliary,
            })
            .map_err(AbdlopCommitmentError::LatticeRing)?;
            AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly))
        }
    };
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial,
    })
}

/// Draws a uniform `Z_q` scalar in `0..modulus_ring.modulus()` via unbiased rejection modulo each prime factor.
pub(super) fn squeeze_zq_scalar_u128(xof: &mut impl Xof, modulus_ring: &AbdlopModulusRing) -> u128 {
    match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => {
            u128::from(squeeze_unbiased_mod_u64(xof, ring.modulus()))
        }
        AbdlopModulusRingSource::CompositeCrt(crt_ring) => {
            let p = crt_ring.primary_ring().modulus();
            let q2 = crt_ring.auxiliary_ring().modulus();
            let r1 = squeeze_unbiased_mod_u64(xof, p);
            let r2 = squeeze_unbiased_mod_u64(xof, q2);
            let r1_mod_q2 = r1.checked_rem(q2).unwrap_or(0);
            let diff = r2
                .saturating_add(q2)
                .saturating_sub(r1_mod_q2)
                .checked_rem(q2)
                .unwrap_or(0);
            let h = u128::from(diff)
                .saturating_mul(u128::from(crt_ring.primary_inv_mod_auxiliary()))
                .checked_rem(u128::from(q2))
                .unwrap_or(0);
            u128::from(r1).saturating_add(u128::from(p).saturating_mul(h))
        }
    }
}

/// Embeds a [`SignedPolynomial`] into [`AbdlopRingElement`] over `modulus_ring`.
pub(super) fn embed_signed_element<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    poly: &SignedPolynomial,
) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
    let polynomial = match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => {
            let embedded = ring_cap
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload { polynomial: poly },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .polynomial;
            AbdlopPolynomialRepresentation::SinglePrime(embedded)
        }
        AbdlopModulusRingSource::CompositeCrt(crt_ring) => {
            let embedded = ring_cap
                .crt_embed_signed(
                    CrtEmbedSignedParams {
                        crt_ring: crt_ring.clone(),
                    },
                    CrtEmbedSignedPayload { polynomial: poly },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .crt_polynomial;
            AbdlopPolynomialRepresentation::CompositeCrt(Box::new(embedded))
        }
    };
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial,
    })
}

/// Transforms an [`AbdlopRingElement`] into [`AbdlopNttElement`].
pub(super) fn ntt_forward_element<R: ILatticeRingCapability>(
    ring_cap: &R,
    element: &AbdlopRingElement,
) -> Result<AbdlopNttElement, AbdlopCommitmentError> {
    match element.modulus_ring().source() {
        AbdlopModulusRingSource::SinglePrime(ring) => match element.representation() {
            Some(AbdlopPolynomialRepresentation::SinglePrime(poly)) => {
                let ntt = ring_cap
                    .ntt_forward(
                        NttForwardParams { ring: ring.clone() },
                        NttForwardPayload { polynomial: poly },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .ntt_polynomial;
                Ok(AbdlopNttElement::SinglePrime(Box::new(ntt)))
            }
            Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None => {
                Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding)
            }
        },
        AbdlopModulusRingSource::CompositeCrt(crt_ring) => match element.representation() {
            Some(AbdlopPolynomialRepresentation::CompositeCrt(crt_poly)) => {
                let primary = ring_cap
                    .ntt_forward(
                        NttForwardParams {
                            ring: crt_ring.primary_ring().clone(),
                        },
                        NttForwardPayload {
                            polynomial: crt_poly.primary(),
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .ntt_polynomial;
                let auxiliary = ring_cap
                    .ntt_forward(
                        NttForwardParams {
                            ring: crt_ring.auxiliary_ring().clone(),
                        },
                        NttForwardPayload {
                            polynomial: crt_poly.auxiliary(),
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .ntt_polynomial;
                Ok(AbdlopNttElement::CompositeCrt {
                    primary: Box::new(primary),
                    auxiliary: Box::new(auxiliary),
                })
            }
            Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None => {
                Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding)
            }
        },
    }
}

/// Evaluates an NTT-domain module inner product and inverts back into an [`AbdlopRingElement`].
pub(super) fn ntt_inner_product_to_element<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &[AbdlopNttElement],
    rhs: &[AbdlopNttElement],
) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
    let polynomial = match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => {
            let mut lhs_vec = Vec::with_capacity(lhs.len());
            let mut rhs_vec = Vec::with_capacity(rhs.len());
            for item in lhs {
                match item {
                    AbdlopNttElement::SinglePrime(ntt) => lhs_vec.push((**ntt).clone()),
                    AbdlopNttElement::CompositeCrt { .. } => {
                        return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                    }
                }
            }
            for item in rhs {
                match item {
                    AbdlopNttElement::SinglePrime(ntt) => rhs_vec.push((**ntt).clone()),
                    AbdlopNttElement::CompositeCrt { .. } => {
                        return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                    }
                }
            }
            let ip_ntt = ring_cap
                .ntt_inner_product(
                    NttInnerProductParams { ring: ring.clone() },
                    NttInnerProductPayload {
                        lhs: &lhs_vec,
                        rhs: &rhs_vec,
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .inner_product;
            let poly = ring_cap
                .ntt_inverse(
                    NttInverseParams { ring: ring.clone() },
                    NttInversePayload {
                        ntt_polynomial: &ip_ntt,
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .polynomial;
            AbdlopPolynomialRepresentation::SinglePrime(poly)
        }
        AbdlopModulusRingSource::CompositeCrt(crt_ring) => {
            let mut lhs_p = Vec::with_capacity(lhs.len());
            let mut lhs_q = Vec::with_capacity(lhs.len());
            let mut rhs_p = Vec::with_capacity(rhs.len());
            let mut rhs_q = Vec::with_capacity(rhs.len());
            for item in lhs {
                match item {
                    AbdlopNttElement::CompositeCrt { primary, auxiliary } => {
                        lhs_p.push((**primary).clone());
                        lhs_q.push((**auxiliary).clone());
                    }
                    AbdlopNttElement::SinglePrime(_) => {
                        return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                    }
                }
            }
            for item in rhs {
                match item {
                    AbdlopNttElement::CompositeCrt { primary, auxiliary } => {
                        rhs_p.push((**primary).clone());
                        rhs_q.push((**auxiliary).clone());
                    }
                    AbdlopNttElement::SinglePrime(_) => {
                        return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                    }
                }
            }
            let ip_p = ring_cap
                .ntt_inner_product(
                    NttInnerProductParams {
                        ring: crt_ring.primary_ring().clone(),
                    },
                    NttInnerProductPayload {
                        lhs: &lhs_p,
                        rhs: &rhs_p,
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .inner_product;
            let poly_p = ring_cap
                .ntt_inverse(
                    NttInverseParams {
                        ring: crt_ring.primary_ring().clone(),
                    },
                    NttInversePayload {
                        ntt_polynomial: &ip_p,
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .polynomial;
            let ip_q = ring_cap
                .ntt_inner_product(
                    NttInnerProductParams {
                        ring: crt_ring.auxiliary_ring().clone(),
                    },
                    NttInnerProductPayload {
                        lhs: &lhs_q,
                        rhs: &rhs_q,
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .inner_product;
            let poly_q = ring_cap
                .ntt_inverse(
                    NttInverseParams {
                        ring: crt_ring.auxiliary_ring().clone(),
                    },
                    NttInversePayload {
                        ntt_polynomial: &ip_q,
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .polynomial;
            let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                crt_ring: crt_ring.clone(),
                primary: poly_p,
                auxiliary: poly_q,
            })
            .map_err(AbdlopCommitmentError::LatticeRing)?;
            AbdlopPolynomialRepresentation::CompositeCrt(Box::new(crt_poly))
        }
    };
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial,
    })
}
