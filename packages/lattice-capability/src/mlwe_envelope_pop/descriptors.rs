//! Closed-identifier implementations (`MlweSecurityCategory`, `MlweParameterPreset`, `MlwePackedComponent`) and
//! constant-time secret amplitude, zero-hygiene, equality, and zeroization helpers for [`super`].

use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use crate::ntt_ring::{RingPolynomial, SignedPolynomial};

use super::interface::{
    MLWE_CAT3_NU_ENV, MLWE_CAT5_NU_ENV, MlweEnvelopePopError, MlwePackedComponent,
    MlwePackedComponentTryFromNameReturn, MlweParameterPreset,
    MlweParameterPresetTryFromNameReturn, MlweSecurityCategory,
    MlweSecurityCategoryFromAlgebraReturn, MlweSecurityCategoryTryFromNameReturn,
};

impl MlweSecurityCategory {
    /// Returns the total canonical snake-case spelling (`"mlwe_cat3"` or `"mlwe_cat5"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cat3 => "mlwe_cat3",
            Self::Cat5 => "mlwe_cat5",
        }
    }

    /// Returns the nonzero framing tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Cat3 => 1,
            Self::Cat5 => 2,
        }
    }

    /// Returns the default `Module-LWE` recipient rank `ν_{env}` (`4` for `Cat3`, `6` for `Cat5`).
    #[must_use]
    pub const fn default_nu_env(self) -> usize {
        match self {
            Self::Cat3 => MLWE_CAT3_NU_ENV,
            Self::Cat5 => MLWE_CAT5_NU_ENV,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`MlweSecurityCategory::ALL`].
    pub fn try_from_name(name: &str) -> MlweSecurityCategoryTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MlweEnvelopePopError::UnknownSecurityCategoryName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Maps `Module-LWE`-backed recipient delivery algebras onto [`MlweSecurityCategory`] and refuses non-`Module-LWE` algebras.
    pub const fn try_from_envelope_algebra(
        algebra: EnvelopeAlgebraIdentifier,
    ) -> MlweSecurityCategoryFromAlgebraReturn {
        match algebra {
            EnvelopeAlgebraIdentifier::ModuleLweCat3 => Ok(Self::Cat3),
            EnvelopeAlgebraIdentifier::ModuleLweCat5
            | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => Ok(Self::Cat5),
            EnvelopeAlgebraIdentifier::ElGamalBls12_381
            | EnvelopeAlgebraIdentifier::ElGamalBn254
            | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
            | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
                Err(MlweEnvelopePopError::UnsupportedEnvelopeAlgebra { algebra })
            }
        }
    }
}

impl TryFrom<&str> for MlweSecurityCategory {
    type Error = MlweEnvelopePopError;

    fn try_from(value: &str) -> MlweSecurityCategoryTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl MlweParameterPreset {
    /// Returns the total canonical snake-case spelling for this preset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cat3SubgaussianFo => "cat3_subgaussian_fo",
            Self::Cat3CauchySchwarzZeroError => "cat3_cauchy_schwarz_zero_error",
            Self::Cat5SubgaussianFo => "cat5_subgaussian_fo",
            Self::Cat5CauchySchwarzZeroError => "cat5_cauchy_schwarz_zero_error",
        }
    }

    /// Returns the nonzero framing tag (`1_u8..=4_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Cat3SubgaussianFo => 1,
            Self::Cat3CauchySchwarzZeroError => 2,
            Self::Cat5SubgaussianFo => 3,
            Self::Cat5CauchySchwarzZeroError => 4,
        }
    }

    /// Returns the governing [`MlweSecurityCategory`] for this preset.
    #[must_use]
    pub const fn security_category(self) -> MlweSecurityCategory {
        match self {
            Self::Cat3SubgaussianFo | Self::Cat3CauchySchwarzZeroError => {
                MlweSecurityCategory::Cat3
            }
            Self::Cat5SubgaussianFo | Self::Cat5CauchySchwarzZeroError => {
                MlweSecurityCategory::Cat5
            }
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`MlweParameterPreset::ALL`].
    pub fn try_from_name(name: &str) -> MlweParameterPresetTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MlweEnvelopePopError::UnknownParameterPresetName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for MlweParameterPreset {
    type Error = MlweEnvelopePopError;

    fn try_from(value: &str) -> MlweParameterPresetTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl MlwePackedComponent {
    /// Returns the total canonical snake-case spelling for this packed boundary component.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicVectorTb => "public_vector_t_b",
            Self::SecretKeySb => "secret_key_s_b",
            Self::KemCiphertextCtKem => "kem_ciphertext_ct_kem",
            Self::PayloadStreamCtPay => "payload_stream_ct_pay",
            Self::CredentialERest => "credential_e_rest",
            Self::WrapCoins => "wrap_coins",
        }
    }

    /// Returns the nonzero framing tag (`1_u8..=6_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::PublicVectorTb => 1,
            Self::SecretKeySb => 2,
            Self::KemCiphertextCtKem => 3,
            Self::PayloadStreamCtPay => 4,
            Self::CredentialERest => 5,
            Self::WrapCoins => 6,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`MlwePackedComponent::ALL`].
    pub fn try_from_name(name: &str) -> MlwePackedComponentTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MlweEnvelopePopError::UnknownPackedComponentName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for MlwePackedComponent {
    type Error = MlweEnvelopePopError;

    fn try_from(value: &str) -> MlwePackedComponentTryFromNameReturn {
        Self::try_from_name(value)
    }
}

pub(super) fn is_all_zero_bytes(bytes: &[u8]) -> bool {
    let mut acc: u8 = 0;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

pub(super) fn is_all_zero_ring_polys(polys: &[RingPolynomial]) -> bool {
    let mut acc: u64 = 0;
    for poly in polys {
        for &c in poly.coefficients() {
            acc |= c;
        }
    }
    acc == 0
}

pub(super) fn ct_is_all_zero_signed_polys(polys: &[SignedPolynomial]) -> Choice {
    let mut non_zero_acc: u64 = 0;
    for poly in polys {
        for &c in poly.coefficients() {
            non_zero_acc |= c.unsigned_abs();
        }
    }
    non_zero_acc.ct_eq(&0_u64)
}

pub(super) fn scrub_signed_poly_vec(polys: &mut Vec<SignedPolynomial>) {
    polys.clear();
}

pub(super) fn ct_check_signed_poly_bounds(
    polys: &[SignedPolynomial],
    max_abs_bound: u64,
    base_poly_index: usize,
) -> Result<(), MlweEnvelopePopError> {
    let mut found_violation = Choice::from(0_u8);
    let mut first_poly_idx: u64 = 0;
    let mut first_coeff_idx: u64 = 0;

    for (offset_idx, poly) in polys.iter().enumerate() {
        let poly_idx_u64 = u64::try_from(base_poly_index.saturating_add(offset_idx)).unwrap_or(0);
        for (coeff_idx, &coeff) in poly.coefficients().iter().enumerate() {
            let coeff_idx_u64 = u64::try_from(coeff_idx).unwrap_or(0);
            let abs_val = coeff.unsigned_abs();
            let (_, borrow) = max_abs_bound.overflowing_sub(abs_val);
            let exceeds = Choice::from(u8::from(borrow));
            let take_first = exceeds & (!found_violation);
            first_poly_idx = u64::conditional_select(&first_poly_idx, &poly_idx_u64, take_first);
            first_coeff_idx = u64::conditional_select(&first_coeff_idx, &coeff_idx_u64, take_first);
            found_violation |= exceeds;
        }
    }

    if bool::from(found_violation) {
        return Err(MlweEnvelopePopError::SecretCoefficientOutOfBounds {
            polynomial_index: usize::try_from(first_poly_idx).unwrap_or(0),
            coefficient_index: usize::try_from(first_coeff_idx).unwrap_or(0),
            max_abs_bound,
        });
    }
    Ok(())
}

pub(super) fn ct_check_payload_poly_bounds(
    polys: &[SignedPolynomial],
    max_payload_abs_bound: u64,
) -> Result<(), MlweEnvelopePopError> {
    let mut found_violation = Choice::from(0_u8);
    let mut first_poly_idx: u64 = 0;
    let mut first_coeff_idx: u64 = 0;

    for (poly_idx, poly) in polys.iter().enumerate() {
        let poly_idx_u64 = u64::try_from(poly_idx).unwrap_or(0);
        for (coeff_idx, &coeff) in poly.coefficients().iter().enumerate() {
            let coeff_idx_u64 = u64::try_from(coeff_idx).unwrap_or(0);
            let abs_val = coeff.unsigned_abs();
            let (_, borrow) = max_payload_abs_bound.overflowing_sub(abs_val);
            let exceeds = Choice::from(u8::from(borrow));
            let take_first = exceeds & (!found_violation);
            first_poly_idx = u64::conditional_select(&first_poly_idx, &poly_idx_u64, take_first);
            first_coeff_idx = u64::conditional_select(&first_coeff_idx, &coeff_idx_u64, take_first);
            found_violation |= exceeds;
        }
    }

    if bool::from(found_violation) {
        return Err(MlweEnvelopePopError::PayloadCoefficientOutOfBounds {
            polynomial_index: usize::try_from(first_poly_idx).unwrap_or(0),
            coefficient_index: usize::try_from(first_coeff_idx).unwrap_or(0),
            max_payload_abs_bound,
        });
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn ct_eq_signed_poly_vecs(lhs: &[SignedPolynomial], rhs: &[SignedPolynomial]) -> Choice {
    if lhs.len() != rhs.len() {
        return Choice::from(0_u8);
    }
    let mut acc = Choice::from(1_u8);
    for (pa, pb) in lhs.iter().zip(rhs.iter()) {
        acc &= Choice::from(u8::from(pa.degree() == pb.degree()));
        let ca = pa.coefficients();
        let cb = pb.coefficients();
        if ca.len() != cb.len() {
            return Choice::from(0_u8);
        }
        for (&a, &b) in ca.iter().zip(cb.iter()) {
            acc &= a.ct_eq(&b);
        }
    }
    acc
}
