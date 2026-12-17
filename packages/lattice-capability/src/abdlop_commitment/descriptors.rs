//! Closed-identifier mappings, validated `FiveModEight` [`super::AbdlopModulusRing`] constructor, and redacted
//! zeroize-on-drop [`super::AbdlopRingElement`] container for [`super`].

use std::fmt::{Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(any(test, feature = "test-support"))]
use crate::ntt_ring::SignedPolynomial;
use crate::ntt_ring::{CyclotomicDegree, ModulusSplittingKind};

use super::interface::{
    AbdlopBindingRegime, AbdlopBindingRegimeTryFromNameReturn, AbdlopCommitmentError,
    AbdlopModulusRing, AbdlopModulusRingConstructorParams, AbdlopModulusRingSource,
    AbdlopModulusRingTryNewReturn, AbdlopPolynomialRepresentation, AbdlopRingElement,
    AbdlopRingElementConstructorParams, AbdlopRingElementTryNewReturn, FiatShamirStage,
    FiatShamirStageTryFromNameReturn, RejectionSamplingMode,
    RejectionSamplingModeTryFromNameReturn,
};

impl AbdlopBindingRegime {
    /// Returns the total canonical snake-case spelling (`"compressing_regime_b"` or `"statistically_binding_regime_a"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CompressingRegimeB => "compressing_regime_b",
            Self::StatisticallyBindingRegimeA => "statistically_binding_regime_a",
        }
    }

    /// Returns the nonzero framing tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::CompressingRegimeB => 1,
            Self::StatisticallyBindingRegimeA => 2,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`AbdlopBindingRegime::ALL`].
    pub fn try_from_name(name: &str) -> AbdlopBindingRegimeTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(AbdlopCommitmentError::UnknownBindingRegimeName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for AbdlopBindingRegime {
    type Error = AbdlopCommitmentError;

    fn try_from(value: &str) -> AbdlopBindingRegimeTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl FiatShamirStage {
    /// Returns the total canonical snake-case spelling for this `E84` Fiat–Shamir stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProjectionStage => "projection_stage",
            Self::AggregationStage => "aggregation_stage",
            Self::BatchingStage => "batching_stage",
            Self::ChallengeStage => "challenge_stage",
        }
    }

    /// Returns the `E84` `0`-based round byte prefix (`0_u8..=3_u8` for `h_1` through `h_4`).
    #[must_use]
    pub const fn round_prefix(self) -> u8 {
        match self {
            Self::ProjectionStage => 0,
            Self::AggregationStage => 1,
            Self::BatchingStage => 2,
            Self::ChallengeStage => 3,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`FiatShamirStage::ALL`].
    pub fn try_from_name(name: &str) -> FiatShamirStageTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(AbdlopCommitmentError::UnknownFiatShamirStageName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for FiatShamirStage {
    type Error = AbdlopCommitmentError;

    fn try_from(value: &str) -> FiatShamirStageTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl RejectionSamplingMode {
    /// Returns the total canonical snake-case spelling (`"standard_rej1"`, `"one_time_sign_rej2"`, `"bimodal_rej0"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StandardRej1 => "standard_rej1",
            Self::OneTimeSignRej2 => "one_time_sign_rej2",
            Self::BimodalRej0 => "bimodal_rej0",
        }
    }

    /// Returns the nonzero framing tag (`1_u8..=3_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::StandardRej1 => 1,
            Self::OneTimeSignRej2 => 2,
            Self::BimodalRej0 => 3,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`RejectionSamplingMode::ALL`].
    pub fn try_from_name(name: &str) -> RejectionSamplingModeTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(AbdlopCommitmentError::UnknownRejectionModeName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for RejectionSamplingMode {
    type Error = AbdlopCommitmentError;

    fn try_from(value: &str) -> RejectionSamplingModeTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl AbdlopModulusRing {
    /// Validates `FiveModEight` cyclotomic splitting on every prime factor and computes modulus metadata.
    pub fn try_new(params: AbdlopModulusRingConstructorParams) -> AbdlopModulusRingTryNewReturn {
        match params.source {
            AbdlopModulusRingSource::SinglePrime(ring) => {
                if ring.splitting_kind() != ModulusSplittingKind::FiveModEight {
                    return Err(AbdlopCommitmentError::ModulusSplittingNotFiveModEight {
                        modulus: ring.modulus(),
                        actual_kind: ring.splitting_kind(),
                    });
                }
                let degree = ring.degree();
                let p = ring.modulus();
                let modulus = u128::from(p);
                let modulus_bits = u128::BITS.saturating_sub(modulus.leading_zeros());
                Ok(Self {
                    source: Box::new(AbdlopModulusRingSource::SinglePrime(ring)),
                    degree,
                    modulus,
                    smallest_prime_factor: p,
                    modulus_bits,
                })
            }
            AbdlopModulusRingSource::CompositeCrt(crt_ring) => {
                let degree = crt_ring.degree();
                let modulus = crt_ring.composite_modulus();
                let smallest_prime_factor = crt_ring
                    .primary_ring()
                    .modulus()
                    .min(crt_ring.auxiliary_ring().modulus());
                let modulus_bits = u128::BITS.saturating_sub(modulus.leading_zeros());
                Ok(Self {
                    source: Box::new(AbdlopModulusRingSource::CompositeCrt(crt_ring)),
                    degree,
                    modulus,
                    smallest_prime_factor,
                    modulus_bits,
                })
            }
        }
    }

    /// Returns the underlying `SinglePrime` or `CompositeCrt` ring source descriptor.
    #[must_use]
    pub fn source(&self) -> &AbdlopModulusRingSource {
        &self.source
    }

    /// Returns the shared [`CyclotomicDegree`] (`Primary256` or `Subring128`).
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.degree
    }

    /// Returns the exact single-prime or composite CRT modulus `q`.
    #[must_use]
    pub const fn modulus(&self) -> u128 {
        self.modulus
    }

    /// Returns `min_k q_k` governing Lemma 2.6 challenge-difference invertibility.
    #[must_use]
    pub const fn smallest_prime_factor(&self) -> u64 {
        self.smallest_prime_factor
    }

    /// Returns the bit width `u128::BITS - modulus.leading_zeros()`.
    #[must_use]
    pub const fn modulus_bits(&self) -> u32 {
        self.modulus_bits
    }

    /// Returns `true` when backed by [`AbdlopModulusRingSource::CompositeCrt`].
    #[must_use]
    pub fn is_composite_crt(&self) -> bool {
        match *self.source {
            AbdlopModulusRingSource::SinglePrime(_) => false,
            AbdlopModulusRingSource::CompositeCrt(_) => true,
        }
    }
}

impl Debug for AbdlopRingElementConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbdlopRingElementConstructorParams")
            .field("modulus_ring", &self.modulus_ring)
            .finish_non_exhaustive()
    }
}

impl AbdlopRingElement {
    /// Validates that `params.polynomial` matches `params.modulus_ring` in variant, degree, and prime factor(s),
    /// moving the representation into zeroize-on-drop custody.
    pub fn try_new(params: AbdlopRingElementConstructorParams) -> AbdlopRingElementTryNewReturn {
        let expected_degree = params.modulus_ring.degree();
        let expected_modulus = params.modulus_ring.modulus();
        match (params.modulus_ring.source(), &params.polynomial) {
            (
                AbdlopModulusRingSource::SinglePrime(ring),
                AbdlopPolynomialRepresentation::SinglePrime(poly),
            ) => {
                if poly.ring() != ring {
                    return Err(AbdlopCommitmentError::ModulusRingMismatch {
                        expected_degree,
                        expected_modulus,
                        actual_degree: poly.degree(),
                        actual_modulus: u128::from(poly.ring().modulus()),
                    });
                }
                let primary_residues = poly.coefficients().to_vec();
                Ok(Self {
                    modulus_ring: params.modulus_ring,
                    backing: vec![params.polynomial],
                    primary_residues,
                    auxiliary_residues: Vec::new(),
                })
            }
            (
                AbdlopModulusRingSource::CompositeCrt(crt_ring),
                AbdlopPolynomialRepresentation::CompositeCrt(crt_poly),
            ) => {
                if crt_poly.crt_ring() != crt_ring {
                    return Err(AbdlopCommitmentError::ModulusRingMismatch {
                        expected_degree,
                        expected_modulus,
                        actual_degree: crt_poly.crt_ring().degree(),
                        actual_modulus: crt_poly.crt_ring().composite_modulus(),
                    });
                }
                let primary_residues = crt_poly.primary().coefficients().to_vec();
                let auxiliary_residues = crt_poly.auxiliary().coefficients().to_vec();
                Ok(Self {
                    modulus_ring: params.modulus_ring,
                    backing: vec![params.polynomial],
                    primary_residues,
                    auxiliary_residues,
                })
            }
            (
                AbdlopModulusRingSource::SinglePrime(_),
                AbdlopPolynomialRepresentation::CompositeCrt(crt_poly),
            ) => Err(AbdlopCommitmentError::ModulusRingMismatch {
                expected_degree,
                expected_modulus,
                actual_degree: crt_poly.crt_ring().degree(),
                actual_modulus: crt_poly.crt_ring().composite_modulus(),
            }),
            (
                AbdlopModulusRingSource::CompositeCrt(_),
                AbdlopPolynomialRepresentation::SinglePrime(poly),
            ) => Err(AbdlopCommitmentError::ModulusRingMismatch {
                expected_degree,
                expected_modulus,
                actual_degree: poly.degree(),
                actual_modulus: u128::from(poly.ring().modulus()),
            }),
        }
    }

    /// Returns the governing [`AbdlopModulusRing`].
    #[must_use]
    pub const fn modulus_ring(&self) -> &AbdlopModulusRing {
        &self.modulus_ring
    }

    /// Returns the polynomial's [`CyclotomicDegree`].
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.modulus_ring.degree()
    }

    /// Borrows the canonical primary-factor residue slice.
    #[must_use]
    pub fn primary_coefficients(&self) -> &[u64] {
        &self.primary_residues
    }

    /// Borrows the canonical auxiliary-factor residue slice on `CompositeCrt`, or `None` on `SinglePrime`.
    #[must_use]
    pub fn auxiliary_coefficients(&self) -> Option<&[u64]> {
        if self.modulus_ring.is_composite_crt() {
            Some(&self.auxiliary_residues)
        } else {
            None
        }
    }

    /// Borrows the underlying [`AbdlopPolynomialRepresentation`] while alive.
    pub(super) fn representation(&self) -> Option<&AbdlopPolynomialRepresentation> {
        self.backing.first()
    }
}

impl Debug for AbdlopRingElement {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbdlopRingElement")
            .field("degree", &self.modulus_ring.degree())
            .field("modulus", &self.modulus_ring.modulus())
            .field("is_composite_crt", &self.modulus_ring.is_composite_crt())
            .finish()
    }
}

impl Display for AbdlopRingElement {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AbdlopRingElement({}, q={}, <redacted>)",
            self.modulus_ring.degree().name(),
            self.modulus_ring.modulus()
        )
    }
}

impl Drop for AbdlopRingElement {
    fn drop(&mut self) {
        self.primary_residues.as_mut_slice().zeroize();
        self.auxiliary_residues.as_mut_slice().zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_u64_slice(&self.primary_residues);
        self.primary_residues.clear();
        self.auxiliary_residues.clear();
        self.backing.clear();
    }
}

impl ZeroizeOnDrop for AbdlopRingElement {}

#[cfg(any(test, feature = "test-support"))]
fn ct_eq_u64_slices(lhs: &[u64], rhs: &[u64]) -> Choice {
    if lhs.len() != rhs.len() {
        return Choice::from(0);
    }
    lhs.ct_eq(rhs)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn ct_eq_i64_slices(lhs: &[i64], rhs: &[i64]) -> Choice {
    if lhs.len() != rhs.len() {
        return Choice::from(0);
    }
    let mut acc = Choice::from(1);
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        acc &= a.ct_eq(&b);
    }
    acc
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn ct_eq_signed_poly_vecs(lhs: &[SignedPolynomial], rhs: &[SignedPolynomial]) -> Choice {
    if lhs.len() != rhs.len() {
        return Choice::from(0);
    }
    let mut acc = Choice::from(1);
    for (pa, pb) in lhs.iter().zip(rhs.iter()) {
        let deg_eq = Choice::from(u8::from(pa.degree() == pb.degree()));
        acc &= deg_eq & ct_eq_i64_slices(pa.coefficients(), pb.coefficients());
    }
    acc
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn ct_eq_ring_element_vecs(
    lhs: &[AbdlopRingElement],
    rhs: &[AbdlopRingElement],
) -> Choice {
    if lhs.len() != rhs.len() {
        return Choice::from(0);
    }
    let mut acc = Choice::from(1);
    for (ea, eb) in lhs.iter().zip(rhs.iter()) {
        acc &= ea.ct_eq(eb);
    }
    acc
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for AbdlopRingElement {
    fn ct_eq(&self, other: &Self) -> Choice {
        let ring_eq = Choice::from(u8::from(self.modulus_ring == other.modulus_ring));
        ring_eq
            & ct_eq_u64_slices(&self.primary_residues, &other.primary_residues)
            & ct_eq_u64_slices(&self.auxiliary_residues, &other.auxiliary_residues)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AbdlopRingElement {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for AbdlopRingElement {}
