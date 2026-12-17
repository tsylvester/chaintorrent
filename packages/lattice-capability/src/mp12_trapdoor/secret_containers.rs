//! Zeroize-on-drop redacted [`super::Mp12TrapdoorSecret`] (`T_0`) and move-only [`super::Mp12Perturbation`]
//! constructors, diagnostic redaction, `Drop` zeroization, and `test-support` constant-time equality for [`super`].

use std::fmt::{Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use subtle::ConstantTimeEq;
use subtle::{Choice, ConditionallySelectable};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::discrete_gaussian::GaussianWidth;
use crate::ntt_ring::{LatticeRingError, RingPolynomial, SignedPolynomial};

use super::cyclotomic_q30::compute_max_slot_s1_squared_q30;
use super::descriptors::{check_poly_ring_match, check_signed_degree_match};
use super::interface::{
    MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12GadgetDescriptor, Mp12HintBundleRef, Mp12HintColumnKind,
    Mp12Perturbation, Mp12PerturbationConstructorParams, Mp12PerturbationTryNewReturn,
    Mp12TrapdoorDistribution, Mp12TrapdoorError, Mp12TrapdoorSecret,
    Mp12TrapdoorSecretConstructorParams, Mp12TrapdoorSecretTryNewReturn,
    TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
use super::uint256_widths::{check_gadget_width_smoothing, check_target_width_above_rounding};

impl<'a> Mp12HintBundleRef<'a> {
    /// Borrows the underlying [`Mp12GadgetDescriptor`].
    #[must_use]
    pub const fn descriptor(self) -> &'a Mp12GadgetDescriptor {
        match self {
            Self::ErasedRz(bundle) => bundle.descriptor(),
            Self::PlantedBezout(bundle) => bundle.descriptor(),
        }
    }

    /// Classifies the closed [`Mp12HintColumnKind`] of this borrowed bundle.
    #[must_use]
    pub const fn kind(self) -> Mp12HintColumnKind {
        match self {
            Self::ErasedRz(_) => Mp12HintColumnKind::ErasedRzLinearHint,
            Self::PlantedBezout(_) => Mp12HintColumnKind::PlantedBezoutHint,
        }
    }

    /// Borrows the `2` hint column vectors `A_1 ∈ R_p^{ν × 2}`.
    #[must_use]
    pub fn a1_columns(self) -> &'a [Vec<RingPolynomial>] {
        match self {
            Self::ErasedRz(bundle) => bundle.a1_columns(),
            Self::PlantedBezout(bundle) => bundle.a1_columns(),
        }
    }
}

fn scrub_signed_matrix(rows: &mut Vec<Vec<SignedPolynomial>>) {
    rows.clear();
}

fn scrub_perturbation_params(params: &mut Mp12PerturbationConstructorParams) {
    params.p1.clear();
    params.p2.clear();
    params.w_bar.clear();
    params.w_gadget.clear();
}

impl Debug for Mp12TrapdoorSecretConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mp12TrapdoorSecretConstructorParams")
            .field("descriptor", &self.descriptor)
            .field("distribution", &self.distribution)
            .field("row_count", &self.r0_rows.len())
            .finish_non_exhaustive()
    }
}

impl Mp12TrapdoorSecret {
    /// Validates `(2ν) × w` dimensions, polynomial degrees, distribution tail ceiling `<= MAX_TRAPDOOR_COEFF_ABS_BOUND`,
    /// and constant-time coefficient bounds, precomputing `max_slot_s1_squared_q30` and scrubbing `params.r0_rows` on refusal.
    pub fn try_new(
        mut params: Mp12TrapdoorSecretConstructorParams,
    ) -> Mp12TrapdoorSecretTryNewReturn {
        let two_nu = params.descriptor.semi_random_columns();
        let w = params.descriptor.gadget_columns();
        let expected_degree = params.descriptor.degree();
        if params.r0_rows.len() != two_nu {
            let actual_rows = params.r0_rows.len();
            scrub_signed_matrix(&mut params.r0_rows);
            return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                expected_rows: two_nu,
                actual_rows,
            });
        }
        for (row_index, row) in params.r0_rows.iter().enumerate() {
            if row.len() != w {
                let actual_columns = row.len();
                scrub_signed_matrix(&mut params.r0_rows);
                return Err(Mp12TrapdoorError::MatrixColumnCountMismatch {
                    row_index,
                    expected_columns: w,
                    actual_columns,
                });
            }
            for poly in row {
                if poly.degree() != expected_degree {
                    let actual_degree = poly.degree();
                    scrub_signed_matrix(&mut params.r0_rows);
                    return Err(Mp12TrapdoorError::LatticeRing(
                        LatticeRingError::DegreeMismatch {
                            expected_degree,
                            actual_degree,
                        },
                    ));
                }
            }
        }

        let max_abs_bound = params.distribution.coefficient_tail_bound();
        if max_abs_bound > MAX_TRAPDOOR_COEFF_ABS_BOUND {
            scrub_signed_matrix(&mut params.r0_rows);
            return Err(Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
                max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
                actual_abs_bound: max_abs_bound,
            });
        }

        let mut found_violation = Choice::from(0_u8);
        let mut first_row: u64 = 0;
        let mut first_col: u64 = 0;
        let mut first_coeff: u64 = 0;

        for (r_idx, row) in params.r0_rows.iter().enumerate() {
            let r_u64 = u64::try_from(r_idx).unwrap_or(0);
            for (c_idx, poly) in row.iter().enumerate() {
                let c_u64 = u64::try_from(c_idx).unwrap_or(0);
                for (k_idx, &coeff) in poly.coefficients().iter().enumerate() {
                    let k_u64 = u64::try_from(k_idx).unwrap_or(0);
                    let abs_val = coeff.unsigned_abs();
                    let (_, borrow) = max_abs_bound.overflowing_sub(abs_val);
                    let exceeds = Choice::from(u8::from(borrow));
                    let record_here = exceeds & (!found_violation);
                    first_row = u64::conditional_select(&first_row, &r_u64, record_here);
                    first_col = u64::conditional_select(&first_col, &c_u64, record_here);
                    first_coeff = u64::conditional_select(&first_coeff, &k_u64, record_here);
                    found_violation |= exceeds;
                }
            }
        }

        if bool::from(found_violation) {
            scrub_signed_matrix(&mut params.r0_rows);
            return Err(Mp12TrapdoorError::TrapdoorCoefficientOutOfBounds {
                row_index: usize::try_from(first_row).unwrap_or(0),
                col_index: usize::try_from(first_col).unwrap_or(0),
                coeff_index: usize::try_from(first_coeff).unwrap_or(0),
                max_abs_bound,
            });
        }

        let max_slot_s1_squared_q30 =
            compute_max_slot_s1_squared_q30(expected_degree, &params.r0_rows);

        Ok(Self {
            descriptor: params.descriptor,
            distribution: params.distribution,
            seed_a_bar: params.seed_a_bar,
            r0_rows: params.r0_rows,
            max_slot_s1_squared_q30,
        })
    }

    /// Borrows the validated [`Mp12GadgetDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &Mp12GadgetDescriptor {
        &self.descriptor
    }

    /// Borrows the bounded [`Mp12TrapdoorDistribution`].
    #[must_use]
    pub const fn distribution(&self) -> &Mp12TrapdoorDistribution {
        &self.distribution
    }

    /// Borrows the `32`-byte deterministic `A'_bar` expansion seed.
    #[must_use]
    pub const fn seed_a_bar(&self) -> &[u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH] {
        &self.seed_a_bar
    }

    /// Borrows the private `(2ν) × w` secret `R_0` rows.
    #[must_use]
    pub fn r0_rows(&self) -> &[Vec<SignedPolynomial>] {
        &self.r0_rows
    }

    /// Returns the `Q30` canonical-embedding slot-wise Hermitian spectral norm bound (`>= s_1(R_0)^2 * 2^{30}`).
    #[must_use]
    pub const fn max_slot_s1_squared_q30(&self) -> u128 {
        self.max_slot_s1_squared_q30
    }
}

impl Debug for Mp12TrapdoorSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mp12TrapdoorSecret")
            .field("degree", &self.descriptor.degree())
            .field("modulus", &self.descriptor.ring().modulus())
            .field("module_rank", &self.descriptor.module_rank())
            .field("gadget_base", &self.descriptor.gadget_base())
            .field("distribution_kind", &self.distribution.kind())
            .finish()
    }
}

impl Display for Mp12TrapdoorSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Mp12TrapdoorSecret({}, p={}, rank={}, b={}, dist={}, <redacted>)",
            self.descriptor.degree().name(),
            self.descriptor.ring().modulus(),
            self.descriptor.module_rank(),
            self.descriptor.gadget_base(),
            self.distribution.kind().name()
        )
    }
}

impl Drop for Mp12TrapdoorSecret {
    fn drop(&mut self) {
        self.r0_rows.clear();
        self.max_slot_s1_squared_q30.zeroize();
        self.seed_a_bar.zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_trapdoor(self.max_slot_s1_squared_q30, self.r0_rows.len());
    }
}

impl ZeroizeOnDrop for Mp12TrapdoorSecret {}

#[cfg(any(test, feature = "test-support"))]
fn ct_eq_signed_poly(lhs: &SignedPolynomial, rhs: &SignedPolynomial) -> Choice {
    let deg_match = (lhs.degree().degree()).ct_eq(&rhs.degree().degree());
    let l_slice = lhs.coefficients();
    let r_slice = rhs.coefficients();
    let min_len = l_slice.len().min(r_slice.len());
    let mut acc = l_slice.len().ct_eq(&r_slice.len());
    for (a, b) in l_slice
        .iter()
        .take(min_len)
        .zip(r_slice.iter().take(min_len))
    {
        acc &= a.ct_eq(b);
    }
    deg_match & acc
}

#[cfg(any(test, feature = "test-support"))]
fn ct_eq_ring_poly(lhs: &RingPolynomial, rhs: &RingPolynomial) -> Choice {
    let ring_match = Choice::from(u8::from(lhs.ring() == rhs.ring()));
    let l_slice = lhs.coefficients();
    let r_slice = rhs.coefficients();
    let min_len = l_slice.len().min(r_slice.len());
    let mut acc = l_slice.len().ct_eq(&r_slice.len());
    for (a, b) in l_slice
        .iter()
        .take(min_len)
        .zip(r_slice.iter().take(min_len))
    {
        acc &= a.ct_eq(b);
    }
    ring_match & acc
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for Mp12TrapdoorSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        let meta_eq = Choice::from(u8::from(
            self.descriptor == other.descriptor && self.distribution == other.distribution,
        ));
        let seed_eq = self
            .seed_a_bar
            .as_slice()
            .ct_eq(other.seed_a_bar.as_slice());
        let rows_len_eq = self.r0_rows.len().ct_eq(&other.r0_rows.len());
        let min_rows = self.r0_rows.len().min(other.r0_rows.len());
        let mut matrix_eq = Choice::from(1_u8);
        for (l_row, r_row) in self
            .r0_rows
            .iter()
            .take(min_rows)
            .zip(other.r0_rows.iter().take(min_rows))
        {
            matrix_eq &= l_row.len().ct_eq(&r_row.len());
            let min_cols = l_row.len().min(r_row.len());
            for (l_poly, r_poly) in l_row.iter().take(min_cols).zip(r_row.iter().take(min_cols)) {
                matrix_eq &= ct_eq_signed_poly(l_poly, r_poly);
            }
        }
        meta_eq & seed_eq & rows_len_eq & matrix_eq
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for Mp12TrapdoorSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for Mp12TrapdoorSecret {}

impl Debug for Mp12PerturbationConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mp12PerturbationConstructorParams")
            .field("descriptor", &self.descriptor)
            .field("target_width", &self.target_width)
            .field("gadget_width", &self.gadget_width)
            .finish_non_exhaustive()
    }
}

impl Mp12Perturbation {
    /// Validates width smoothing inequalities, vector counts, polynomial degrees, and ring alignment, moving inputs into
    /// move-only (`!Clone`, `!Copy`) zeroize-on-drop custody and scrubbing all buffers on refusal.
    pub fn try_new(mut params: Mp12PerturbationConstructorParams) -> Mp12PerturbationTryNewReturn {
        if let Err(err) =
            check_gadget_width_smoothing(params.descriptor.gadget_base(), params.gadget_width)
        {
            scrub_perturbation_params(&mut params);
            return Err(err);
        }
        if let Err(err) =
            check_target_width_above_rounding(params.gadget_width, params.target_width)
        {
            scrub_perturbation_params(&mut params);
            return Err(err);
        }

        let two_nu = params.descriptor.semi_random_columns();
        let w = params.descriptor.gadget_columns();
        let nu = params.descriptor.module_rank();
        if params.p1.len() != two_nu {
            let actual_rows = params.p1.len();
            scrub_perturbation_params(&mut params);
            return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                expected_rows: two_nu,
                actual_rows,
            });
        }
        if params.p2.len() != w {
            let actual_rows = params.p2.len();
            scrub_perturbation_params(&mut params);
            return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                expected_rows: w,
                actual_rows,
            });
        }
        if params.w_bar.len() != nu {
            let actual_rows = params.w_bar.len();
            scrub_perturbation_params(&mut params);
            return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                expected_rows: nu,
                actual_rows,
            });
        }
        if params.w_gadget.len() != nu {
            let actual_rows = params.w_gadget.len();
            scrub_perturbation_params(&mut params);
            return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                expected_rows: nu,
                actual_rows,
            });
        }

        let expected_degree = params.descriptor.degree();
        for poly in params.p1.iter().chain(params.p2.iter()) {
            if let Err(err) = check_signed_degree_match(expected_degree, poly) {
                scrub_perturbation_params(&mut params);
                return Err(err);
            }
        }
        for poly in params.w_bar.iter().chain(params.w_gadget.iter()) {
            if let Err(err) = check_poly_ring_match(params.descriptor.ring(), poly) {
                scrub_perturbation_params(&mut params);
                return Err(err);
            }
        }

        Ok(Self {
            descriptor: params.descriptor,
            target_width: params.target_width,
            gadget_width: params.gadget_width,
            p1: params.p1,
            p2: params.p2,
            w_bar: params.w_bar,
            w_gadget: params.w_gadget,
        })
    }

    /// Borrows the validated [`Mp12GadgetDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &Mp12GadgetDescriptor {
        &self.descriptor
    }

    /// Returns the spherical target preimage [`GaussianWidth`] `s`.
    #[must_use]
    pub const fn target_width(&self) -> GaussianWidth {
        self.target_width
    }

    /// Returns the gadget preimage [`GaussianWidth`] `σ_G`.
    #[must_use]
    pub const fn gadget_width(&self) -> GaussianWidth {
        self.gadget_width
    }

    /// Borrows the private top perturbation vector `p_1 ∈ R^{2ν}`.
    #[must_use]
    pub fn p1(&self) -> &[SignedPolynomial] {
        &self.p1
    }

    /// Borrows the private gadget-block perturbation vector `p_2 ∈ R^w`.
    #[must_use]
    pub fn p2(&self) -> &[SignedPolynomial] {
        &self.p2
    }

    /// Borrows `w_bar = A_bar * (p_1 - R_0 * p_2) mod p ∈ R_p^ν`.
    #[must_use]
    pub fn w_bar(&self) -> &[RingPolynomial] {
        &self.w_bar
    }

    /// Borrows `w_gadget = G * p_2 mod p ∈ R_p^ν`.
    #[must_use]
    pub fn w_gadget(&self) -> &[RingPolynomial] {
        &self.w_gadget
    }
}

impl Debug for Mp12Perturbation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mp12Perturbation")
            .field("degree", &self.descriptor.degree())
            .field("modulus", &self.descriptor.ring().modulus())
            .field("module_rank", &self.descriptor.module_rank())
            .field("gadget_base", &self.descriptor.gadget_base())
            .field("target_width", &self.target_width)
            .field("gadget_width", &self.gadget_width)
            .finish()
    }
}

impl Display for Mp12Perturbation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Mp12Perturbation({}, p={}, rank={}, b={}, s={}/{}, sigma_g={}/{}, <redacted>)",
            self.descriptor.degree().name(),
            self.descriptor.ring().modulus(),
            self.descriptor.module_rank(),
            self.descriptor.gadget_base(),
            self.target_width.numerator(),
            self.target_width.denominator(),
            self.gadget_width.numerator(),
            self.gadget_width.denominator()
        )
    }
}

impl Drop for Mp12Perturbation {
    fn drop(&mut self) {
        self.p1.clear();
        self.p2.clear();
        self.w_bar.clear();
        self.w_gadget.clear();
        #[cfg(test)]
        super::test::observe_scrubbed_perturbation_counts(
            self.p1.len(),
            self.p2.len(),
            self.w_bar.len(),
            self.w_gadget.len(),
        );
    }
}

impl ZeroizeOnDrop for Mp12Perturbation {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for Mp12Perturbation {
    fn ct_eq(&self, other: &Self) -> Choice {
        let meta_eq = Choice::from(u8::from(
            self.descriptor == other.descriptor
                && self.target_width == other.target_width
                && self.gadget_width == other.gadget_width,
        ));
        let mut vecs_eq = self.p1.len().ct_eq(&other.p1.len())
            & self.p2.len().ct_eq(&other.p2.len())
            & self.w_bar.len().ct_eq(&other.w_bar.len())
            & self.w_gadget.len().ct_eq(&other.w_gadget.len());
        for (a, b) in self.p1.iter().zip(other.p1.iter()) {
            vecs_eq &= ct_eq_signed_poly(a, b);
        }
        for (a, b) in self.p2.iter().zip(other.p2.iter()) {
            vecs_eq &= ct_eq_signed_poly(a, b);
        }
        for (a, b) in self.w_bar.iter().zip(other.w_bar.iter()) {
            vecs_eq &= ct_eq_ring_poly(a, b);
        }
        for (a, b) in self.w_gadget.iter().zip(other.w_gadget.iter()) {
            vecs_eq &= ct_eq_ring_poly(a, b);
        }
        meta_eq & vecs_eq
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for Mp12Perturbation {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for Mp12Perturbation {}
