//! Unified `SinglePrime` and `CompositeCrt` `R_q` modular addition, subtraction, scalar multiplication,
//! `σ_{-1}`-conjugation, centered/canonical Garner residue extraction, and residue embedding helpers for [`super`].

use crate::ntt_ring::{
    CenterLiftParams, CenterLiftPayload, CrtReconstructCenteredParams,
    CrtReconstructCenteredPayload, CrtRingPolynomial, CrtRingPolynomialConstructorParams,
    ILatticeRingCapability, RingAddModParams, RingAddModPayload, RingConjugateAutomorphismParams,
    RingConjugateAutomorphismPayload, RingPolynomial, RingPolynomialConstructorParams,
    RingScaleModParams, RingScaleModPayload, RingSubModParams, RingSubModPayload,
};

use super::interface::{
    AbdlopCommitmentError, AbdlopModulusRing, AbdlopModulusRingSource,
    AbdlopPolynomialRepresentation, AbdlopRingElement, AbdlopRingElementConstructorParams,
};

/// Computes `(lhs + rhs) mod q` over `modulus_ring`.
pub(super) fn add_ring_elements<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
    let polynomial = match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => {
            let (lp, rp) = match (lhs.representation(), rhs.representation()) {
                (
                    Some(AbdlopPolynomialRepresentation::SinglePrime(lp)),
                    Some(AbdlopPolynomialRepresentation::SinglePrime(rp)),
                ) => (lp, rp),
                (
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None,
                    Some(
                        AbdlopPolynomialRepresentation::SinglePrime(_)
                        | AbdlopPolynomialRepresentation::CompositeCrt(_),
                    )
                    | None,
                )
                | (
                    Some(AbdlopPolynomialRepresentation::SinglePrime(_)),
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None,
                ) => {
                    return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                }
            };
            let sum = ring_cap
                .add_mod(
                    RingAddModParams { ring: ring.clone() },
                    RingAddModPayload { lhs: lp, rhs: rp },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .sum;
            AbdlopPolynomialRepresentation::SinglePrime(sum)
        }
        AbdlopModulusRingSource::CompositeCrt(crt) => {
            let (lc, rc) = match (lhs.representation(), rhs.representation()) {
                (
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(lc)),
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(rc)),
                ) => (lc, rc),
                (
                    Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None,
                    Some(
                        AbdlopPolynomialRepresentation::SinglePrime(_)
                        | AbdlopPolynomialRepresentation::CompositeCrt(_),
                    )
                    | None,
                )
                | (
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(_)),
                    Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None,
                ) => {
                    return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                }
            };
            let primary = ring_cap
                .add_mod(
                    RingAddModParams {
                        ring: crt.primary_ring().clone(),
                    },
                    RingAddModPayload {
                        lhs: lc.primary(),
                        rhs: rc.primary(),
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .sum;
            let auxiliary = ring_cap
                .add_mod(
                    RingAddModParams {
                        ring: crt.auxiliary_ring().clone(),
                    },
                    RingAddModPayload {
                        lhs: lc.auxiliary(),
                        rhs: rc.auxiliary(),
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .sum;
            let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                crt_ring: crt.clone(),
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

/// Computes `(lhs - rhs) mod q` over `modulus_ring`.
pub(super) fn sub_ring_elements<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    lhs: &AbdlopRingElement,
    rhs: &AbdlopRingElement,
) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
    let polynomial = match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => {
            let (lp, rp) = match (lhs.representation(), rhs.representation()) {
                (
                    Some(AbdlopPolynomialRepresentation::SinglePrime(lp)),
                    Some(AbdlopPolynomialRepresentation::SinglePrime(rp)),
                ) => (lp, rp),
                (
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None,
                    Some(
                        AbdlopPolynomialRepresentation::SinglePrime(_)
                        | AbdlopPolynomialRepresentation::CompositeCrt(_),
                    )
                    | None,
                )
                | (
                    Some(AbdlopPolynomialRepresentation::SinglePrime(_)),
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None,
                ) => {
                    return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                }
            };
            let difference = ring_cap
                .sub_mod(
                    RingSubModParams { ring: ring.clone() },
                    RingSubModPayload { lhs: lp, rhs: rp },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .difference;
            AbdlopPolynomialRepresentation::SinglePrime(difference)
        }
        AbdlopModulusRingSource::CompositeCrt(crt) => {
            let (lc, rc) = match (lhs.representation(), rhs.representation()) {
                (
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(lc)),
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(rc)),
                ) => (lc, rc),
                (
                    Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None,
                    Some(
                        AbdlopPolynomialRepresentation::SinglePrime(_)
                        | AbdlopPolynomialRepresentation::CompositeCrt(_),
                    )
                    | None,
                )
                | (
                    Some(AbdlopPolynomialRepresentation::CompositeCrt(_)),
                    Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None,
                ) => {
                    return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
                }
            };
            let primary = ring_cap
                .sub_mod(
                    RingSubModParams {
                        ring: crt.primary_ring().clone(),
                    },
                    RingSubModPayload {
                        lhs: lc.primary(),
                        rhs: rc.primary(),
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .difference;
            let auxiliary = ring_cap
                .sub_mod(
                    RingSubModParams {
                        ring: crt.auxiliary_ring().clone(),
                    },
                    RingSubModPayload {
                        lhs: lc.auxiliary(),
                        rhs: rc.auxiliary(),
                    },
                )
                .map_err(AbdlopCommitmentError::LatticeRing)?
                .difference;
            let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                crt_ring: crt.clone(),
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

/// Multiplies `element` by `scalar` modulo each prime factor of `modulus_ring`.
pub(super) fn scale_ring_element_u128<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    element: &AbdlopRingElement,
    scalar: u128,
) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
    let polynomial = match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => match element.representation() {
            Some(AbdlopPolynomialRepresentation::SinglePrime(poly)) => {
                let s = u64::try_from(scalar.checked_rem(u128::from(ring.modulus())).unwrap_or(0))
                    .unwrap_or(0);
                let scaled = ring_cap
                    .scale_mod(
                        RingScaleModParams {
                            ring: ring.clone(),
                            scalar: s,
                        },
                        RingScaleModPayload { polynomial: poly },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .scaled;
                AbdlopPolynomialRepresentation::SinglePrime(scaled)
            }
            Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None => {
                return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
            }
        },
        AbdlopModulusRingSource::CompositeCrt(crt) => match element.representation() {
            Some(AbdlopPolynomialRepresentation::CompositeCrt(crt_poly)) => {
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
                            polynomial: crt_poly.primary(),
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .scaled;
                let auxiliary = ring_cap
                    .scale_mod(
                        RingScaleModParams {
                            ring: crt.auxiliary_ring().clone(),
                            scalar: sq,
                        },
                        RingScaleModPayload {
                            polynomial: crt_poly.auxiliary(),
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .scaled;
                let out = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                    crt_ring: crt.clone(),
                    primary,
                    auxiliary,
                })
                .map_err(AbdlopCommitmentError::LatticeRing)?;
                AbdlopPolynomialRepresentation::CompositeCrt(Box::new(out))
            }
            Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None => {
                return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
            }
        },
    };
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial,
    })
}

/// Evaluates `σ_{-1}(element)` over `modulus_ring`.
pub(super) fn conjugate_ring_element<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    element: &AbdlopRingElement,
) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
    let polynomial = match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => match element.representation() {
            Some(AbdlopPolynomialRepresentation::SinglePrime(poly)) => {
                let conjugated = ring_cap
                    .conjugate_automorphism(
                        RingConjugateAutomorphismParams { ring: ring.clone() },
                        RingConjugateAutomorphismPayload { polynomial: poly },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .conjugated;
                AbdlopPolynomialRepresentation::SinglePrime(conjugated)
            }
            Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None => {
                return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
            }
        },
        AbdlopModulusRingSource::CompositeCrt(crt) => match element.representation() {
            Some(AbdlopPolynomialRepresentation::CompositeCrt(crt_poly)) => {
                let primary = ring_cap
                    .conjugate_automorphism(
                        RingConjugateAutomorphismParams {
                            ring: crt.primary_ring().clone(),
                        },
                        RingConjugateAutomorphismPayload {
                            polynomial: crt_poly.primary(),
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .conjugated;
                let auxiliary = ring_cap
                    .conjugate_automorphism(
                        RingConjugateAutomorphismParams {
                            ring: crt.auxiliary_ring().clone(),
                        },
                        RingConjugateAutomorphismPayload {
                            polynomial: crt_poly.auxiliary(),
                        },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .conjugated;
                let out = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                    crt_ring: crt.clone(),
                    primary,
                    auxiliary,
                })
                .map_err(AbdlopCommitmentError::LatticeRing)?;
                AbdlopPolynomialRepresentation::CompositeCrt(Box::new(out))
            }
            Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None => {
                return Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding);
            }
        },
    };
    AbdlopRingElement::try_new(AbdlopRingElementConstructorParams {
        modulus_ring: modulus_ring.clone(),
        polynomial,
    })
}

/// Reconstructs centered coefficients in `[-(q - 1)/2, (q - 1)/2]` (`i128`) for `element`.
pub(super) fn element_centered_residues_i128<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    element: &AbdlopRingElement,
) -> Result<Vec<i128>, AbdlopCommitmentError> {
    match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => match element.representation() {
            Some(AbdlopPolynomialRepresentation::SinglePrime(poly)) => {
                let centered = ring_cap
                    .center_lift(
                        CenterLiftParams { ring: ring.clone() },
                        CenterLiftPayload { polynomial: poly },
                    )
                    .map_err(AbdlopCommitmentError::LatticeRing)?
                    .centered;
                Ok(centered
                    .coefficients()
                    .iter()
                    .map(|&c| i128::from(c))
                    .collect())
            }
            Some(AbdlopPolynomialRepresentation::CompositeCrt(_)) | None => {
                Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding)
            }
        },
        AbdlopModulusRingSource::CompositeCrt(crt) => match element.representation() {
            Some(AbdlopPolynomialRepresentation::CompositeCrt(crt_poly)) => ring_cap
                .crt_reconstruct_centered(
                    CrtReconstructCenteredParams {
                        crt_ring: crt.clone(),
                    },
                    CrtReconstructCenteredPayload {
                        crt_polynomial: crt_poly,
                    },
                )
                .map(|r| r.centered_coefficients)
                .map_err(AbdlopCommitmentError::LatticeRing),
            Some(AbdlopPolynomialRepresentation::SinglePrime(_)) | None => {
                Err(AbdlopCommitmentError::InvalidCommitmentFrameEncoding)
            }
        },
    }
}

/// Reconstructs canonical non-negative residues in `[0, q)` (`u128`) for `element`.
pub(super) fn element_canonical_residues_u128<R: ILatticeRingCapability>(
    ring_cap: &R,
    modulus_ring: &AbdlopModulusRing,
    element: &AbdlopRingElement,
) -> Result<Vec<u128>, AbdlopCommitmentError> {
    let q = modulus_ring.modulus();
    let centered = element_centered_residues_i128(ring_cap, modulus_ring, element)?;
    let mut out = Vec::with_capacity(centered.len());
    for c in centered {
        if c >= 0 {
            out.push(u128::try_from(c).unwrap_or(0));
        } else {
            out.push(q.saturating_sub(c.unsigned_abs()));
        }
    }
    Ok(out)
}

/// Constructs an [`AbdlopRingElement`] by reducing `d` `u128` residues modulo each prime factor of `modulus_ring`.
pub(super) fn element_from_residues_u128(
    modulus_ring: &AbdlopModulusRing,
    residues: &[u128],
) -> Result<AbdlopRingElement, AbdlopCommitmentError> {
    let polynomial = match modulus_ring.source() {
        AbdlopModulusRingSource::SinglePrime(ring) => {
            let p128 = u128::from(ring.modulus());
            let coefficients: Vec<u64> = residues
                .iter()
                .map(|&r| u64::try_from(r.checked_rem(p128).unwrap_or(0)).unwrap_or(0))
                .collect();
            let poly = RingPolynomial::try_new(RingPolynomialConstructorParams {
                ring: ring.clone(),
                coefficients,
            })
            .map_err(AbdlopCommitmentError::LatticeRing)?;
            AbdlopPolynomialRepresentation::SinglePrime(poly)
        }
        AbdlopModulusRingSource::CompositeCrt(crt) => {
            let p128 = u128::from(crt.primary_ring().modulus());
            let q128 = u128::from(crt.auxiliary_ring().modulus());
            let prim_coeffs: Vec<u64> = residues
                .iter()
                .map(|&r| u64::try_from(r.checked_rem(p128).unwrap_or(0)).unwrap_or(0))
                .collect();
            let aux_coeffs: Vec<u64> = residues
                .iter()
                .map(|&r| u64::try_from(r.checked_rem(q128).unwrap_or(0)).unwrap_or(0))
                .collect();
            let primary = RingPolynomial::try_new(RingPolynomialConstructorParams {
                ring: crt.primary_ring().clone(),
                coefficients: prim_coeffs,
            })
            .map_err(AbdlopCommitmentError::LatticeRing)?;
            let auxiliary = RingPolynomial::try_new(RingPolynomialConstructorParams {
                ring: crt.auxiliary_ring().clone(),
                coefficients: aux_coeffs,
            })
            .map_err(AbdlopCommitmentError::LatticeRing)?;
            let crt_poly = CrtRingPolynomial::try_new(CrtRingPolynomialConstructorParams {
                crt_ring: crt.clone(),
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
