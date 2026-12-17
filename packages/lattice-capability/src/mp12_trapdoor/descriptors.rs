//! Closed distribution/hint-kind methods and validated `[MP12]` gadget, parity-matrix, and 2-column hint-bundle
//! constructors for [`super`].

use crate::discrete_gaussian::{CBD2_ABS_BOUND, TERNARY_ABS_BOUND};
use crate::ntt_ring::{
    CyclotomicDegree, LatticeRingError, MAX_MODULE_DIMENSION, PrimeRingDescriptor, RingPolynomial,
    SignedPolynomial,
};

use super::interface::{
    HINT_COLUMN_COUNT, MAX_GADGET_BASE, MAX_SPECTRAL_RATIO_DENOMINATOR, MAX_TRAPDOOR_RANK,
    MIN_GADGET_BASE, MIN_TRAPDOOR_RANK, Mp12ErasedRzHintBundle,
    Mp12ErasedRzHintBundleConstructorParams, Mp12ErasedRzHintBundleTryNewReturn,
    Mp12GadgetDescriptor, Mp12GadgetDescriptorConstructorParams, Mp12GadgetDescriptorTryNewReturn,
    Mp12HintColumnKind, Mp12HintColumnKindTryFromNameReturn, Mp12PlantedBezoutHintBundle,
    Mp12PlantedBezoutHintBundleConstructorParams, Mp12PlantedBezoutHintBundleTryNewReturn,
    Mp12PublicParityMatrix, Mp12PublicParityMatrixConstructorParams,
    Mp12PublicParityMatrixTryNewReturn, Mp12TrapdoorDistribution, Mp12TrapdoorDistributionKind,
    Mp12TrapdoorDistributionKindTryFromNameReturn, Mp12TrapdoorError, SpectralRatioBound,
    SpectralRatioBoundConstructorParams, SpectralRatioBoundTryNewReturn,
    TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};

const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let rem = match a.checked_rem(b) {
            Some(r) => r,
            None => 0,
        };
        a = b;
        b = rem;
    }
    a
}

impl Mp12TrapdoorDistributionKind {
    /// Returns the total canonical lowercase snake-case spelling for this closed trapdoor distribution kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroCenteredGaussian => "zero_centered_gaussian",
            Self::CenteredBinomialEta2 => "centered_binomial_eta2",
            Self::UniformTernary => "uniform_ternary",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=3_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ZeroCenteredGaussian => 1_u8,
            Self::CenteredBinomialEta2 => 2_u8,
            Self::UniformTernary => 3_u8,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> Mp12TrapdoorDistributionKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(Mp12TrapdoorError::UnknownTrapdoorDistributionName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for Mp12TrapdoorDistributionKind {
    type Error = Mp12TrapdoorError;

    fn try_from(value: &str) -> Mp12TrapdoorDistributionKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl Mp12TrapdoorDistribution {
    /// Returns the closed [`Mp12TrapdoorDistributionKind`] discriminant of this distribution.
    #[must_use]
    pub const fn kind(&self) -> Mp12TrapdoorDistributionKind {
        match self {
            Self::ZeroCenteredGaussian { .. } => Mp12TrapdoorDistributionKind::ZeroCenteredGaussian,
            Self::CenteredBinomialEta2 => Mp12TrapdoorDistributionKind::CenteredBinomialEta2,
            Self::UniformTernary => Mp12TrapdoorDistributionKind::UniformTernary,
        }
    }

    /// Returns the exact inclusive absolute coefficient bound (`ceil(20 σ)`, `2`, or `1`).
    #[must_use]
    pub fn coefficient_tail_bound(&self) -> u64 {
        match self {
            Self::ZeroCenteredGaussian { width } => width.tailcut_abs_bound(),
            Self::CenteredBinomialEta2 => CBD2_ABS_BOUND,
            Self::UniformTernary => TERNARY_ABS_BOUND,
        }
    }
}

impl Mp12HintColumnKind {
    /// Returns the total canonical lowercase snake-case spelling for this closed hint-column kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ErasedRzLinearHint => "erased_rz_linear_hint",
            Self::PlantedBezoutHint => "planted_bezout_hint",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ErasedRzLinearHint => 1_u8,
            Self::PlantedBezoutHint => 2_u8,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`Self::ALL`].
    pub fn try_from_name(name: &str) -> Mp12HintColumnKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(Mp12TrapdoorError::UnknownHintColumnKindName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for Mp12HintColumnKind {
    type Error = Mp12TrapdoorError;

    fn try_from(value: &str) -> Mp12HintColumnKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl Mp12GadgetDescriptor {
    /// Validates module rank `1..=63`, integer gadget base `2..=min(MAX_GADGET_BASE, p - 1)`, and extended column
    /// total `2ν + ν τ + 2 <= MAX_MODULE_DIMENSION`, computing `[1, b, ..., b^{τ - 1}]`.
    pub fn try_new(
        params: Mp12GadgetDescriptorConstructorParams,
    ) -> Mp12GadgetDescriptorTryNewReturn {
        if !(MIN_TRAPDOOR_RANK..=MAX_TRAPDOOR_RANK).contains(&params.module_rank) {
            return Err(Mp12TrapdoorError::RankOutOfBounds {
                min_rank: MIN_TRAPDOOR_RANK,
                max_rank: MAX_TRAPDOOR_RANK,
                actual_rank: params.module_rank,
            });
        }
        let modulus = params.ring.modulus();
        if params.gadget_base < MIN_GADGET_BASE
            || params.gadget_base > MAX_GADGET_BASE
            || params.gadget_base >= modulus
        {
            return Err(Mp12TrapdoorError::GadgetBaseOutOfBounds {
                min_base: MIN_GADGET_BASE,
                max_base: MAX_GADGET_BASE,
                modulus,
                actual_base: params.gadget_base,
            });
        }

        let p_128 = u128::from(modulus);
        let b_128 = u128::from(params.gadget_base);
        let mut gadget_powers = Vec::new();
        let mut power_128: u128 = 1;
        while power_128 < p_128 {
            let power_u64 = u64::try_from(power_128).unwrap_or(modulus);
            gadget_powers.push(power_u64);
            power_128 = power_128.saturating_mul(b_128);
        }
        let gadget_digits = gadget_powers.len();
        let semi_random_columns = params.module_rank.saturating_mul(2);
        let gadget_columns = params.module_rank.saturating_mul(gadget_digits);
        let base_columns = semi_random_columns.saturating_add(gadget_columns);
        let extended_columns = base_columns.saturating_add(HINT_COLUMN_COUNT);
        if extended_columns > MAX_MODULE_DIMENSION {
            return Err(Mp12TrapdoorError::ExtendedColumnsExceedMaximum {
                max_columns: MAX_MODULE_DIMENSION,
                actual_columns: extended_columns,
            });
        }

        Ok(Self {
            ring: params.ring,
            module_rank: params.module_rank,
            gadget_base: params.gadget_base,
            gadget_digits,
            semi_random_columns,
            gadget_columns,
            base_columns,
            extended_columns,
            gadget_powers,
        })
    }

    /// Returns the validated [`PrimeRingDescriptor`] `R_p`.
    #[must_use]
    pub const fn ring(&self) -> &PrimeRingDescriptor {
        &self.ring
    }

    /// Returns the polynomial [`CyclotomicDegree`] `d ∈ {256, 128}`.
    #[must_use]
    pub const fn degree(&self) -> CyclotomicDegree {
        self.ring.degree()
    }

    /// Returns the module rank `ν`.
    #[must_use]
    pub const fn module_rank(&self) -> usize {
        self.module_rank
    }

    /// Returns the integer gadget base `b`.
    #[must_use]
    pub const fn gadget_base(&self) -> u64 {
        self.gadget_base
    }

    /// Returns the unique gadget digit count `τ >= 2` (`b^{τ - 1} < p < b^τ`).
    #[must_use]
    pub const fn gadget_digits(&self) -> usize {
        self.gadget_digits
    }

    /// Returns the semi-random HNF prefix column count `2 * ν`.
    #[must_use]
    pub const fn semi_random_columns(&self) -> usize {
        self.semi_random_columns
    }

    /// Returns the gadget block column count `w = ν * τ`.
    #[must_use]
    pub const fn gadget_columns(&self) -> usize {
        self.gadget_columns
    }

    /// Returns the base parity-matrix column count `μ_0 = 2 * ν + ν * τ`.
    #[must_use]
    pub const fn base_columns(&self) -> usize {
        self.base_columns
    }

    /// Returns the extended parity-matrix column count `μ_0 + 2`.
    #[must_use]
    pub const fn extended_columns(&self) -> usize {
        self.extended_columns
    }

    /// Borrows the ascending gadget power slice `[1, b, ..., b^{τ - 1}]`.
    #[must_use]
    pub fn gadget_powers(&self) -> &[u64] {
        &self.gadget_powers
    }
}

impl SpectralRatioBound {
    /// Validates `denominator ∈ 1..=MAX_SPECTRAL_RATIO_DENOMINATOR` and `numerator >= denominator`, canonicalizing by `gcd`.
    pub fn try_new(params: SpectralRatioBoundConstructorParams) -> SpectralRatioBoundTryNewReturn {
        if params.denominator == 0 || params.denominator > MAX_SPECTRAL_RATIO_DENOMINATOR {
            return Err(Mp12TrapdoorError::SpectralRatioDenominatorOutOfBounds {
                min_denominator: 1,
                max_denominator: MAX_SPECTRAL_RATIO_DENOMINATOR,
                actual_denominator: params.denominator,
            });
        }
        if params.numerator < params.denominator {
            return Err(Mp12TrapdoorError::SpectralRatioBelowUnity {
                numerator: params.numerator,
                denominator: params.denominator,
            });
        }
        let divisor = gcd_u64(params.numerator, params.denominator).max(1);
        let numerator = params.numerator.checked_div(divisor).unwrap_or(1);
        let denominator = params.denominator.checked_div(divisor).unwrap_or(1);
        Ok(Self {
            numerator,
            denominator,
        })
    }

    /// Returns the `gcd`-canonicalized numerator (`>= denominator`).
    #[must_use]
    pub const fn numerator(&self) -> u64 {
        self.numerator
    }

    /// Returns the `gcd`-canonicalized denominator (`1..=MAX_SPECTRAL_RATIO_DENOMINATOR`).
    #[must_use]
    pub const fn denominator(&self) -> u64 {
        self.denominator
    }
}

pub(super) fn check_poly_ring_match(
    expected_ring: &PrimeRingDescriptor,
    poly: &RingPolynomial,
) -> Result<(), Mp12TrapdoorError> {
    if poly.ring() != expected_ring {
        return Err(Mp12TrapdoorError::LatticeRing(
            LatticeRingError::RingDescriptorMismatch {
                expected_degree: expected_ring.degree(),
                expected_modulus: expected_ring.modulus(),
                actual_degree: poly.ring().degree(),
                actual_modulus: poly.ring().modulus(),
            },
        ));
    }
    Ok(())
}

pub(super) fn check_signed_degree_match(
    expected_degree: CyclotomicDegree,
    poly: &SignedPolynomial,
) -> Result<(), Mp12TrapdoorError> {
    if poly.degree() != expected_degree {
        return Err(Mp12TrapdoorError::LatticeRing(
            LatticeRingError::DegreeMismatch {
                expected_degree,
                actual_degree: poly.degree(),
            },
        ));
    }
    Ok(())
}

pub(super) fn validate_a1_columns(
    descriptor: &Mp12GadgetDescriptor,
    a1_columns: &[Vec<RingPolynomial>],
) -> Result<(), Mp12TrapdoorError> {
    if a1_columns.len() != HINT_COLUMN_COUNT {
        return Err(Mp12TrapdoorError::MatrixColumnCountMismatch {
            row_index: 0,
            expected_columns: HINT_COLUMN_COUNT,
            actual_columns: a1_columns.len(),
        });
    }
    let nu = descriptor.module_rank();
    for col in a1_columns {
        if col.len() != nu {
            return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
                expected_rows: nu,
                actual_rows: col.len(),
            });
        }
        for entry in col {
            check_poly_ring_match(descriptor.ring(), entry)?;
        }
    }
    Ok(())
}

fn validate_ring_matrix_rows(
    ring: &PrimeRingDescriptor,
    rows: &[Vec<RingPolynomial>],
    expected_rows: usize,
    expected_columns: usize,
) -> Result<(), Mp12TrapdoorError> {
    if rows.len() != expected_rows {
        return Err(Mp12TrapdoorError::MatrixRowCountMismatch {
            expected_rows,
            actual_rows: rows.len(),
        });
    }
    for (row_index, row) in rows.iter().enumerate() {
        if row.len() != expected_columns {
            return Err(Mp12TrapdoorError::MatrixColumnCountMismatch {
                row_index,
                expected_columns,
                actual_columns: row.len(),
            });
        }
        for entry in row {
            check_poly_ring_match(ring, entry)?;
        }
    }
    Ok(())
}

impl Mp12PublicParityMatrix {
    /// Validates `ν × ν` `a_bar_prime_rows` and `ν × w` `a_gadget_rows` dimensions and ring alignment.
    pub fn try_new(
        params: Mp12PublicParityMatrixConstructorParams,
    ) -> Mp12PublicParityMatrixTryNewReturn {
        let nu = params.descriptor.module_rank();
        let w = params.descriptor.gadget_columns();
        validate_ring_matrix_rows(params.descriptor.ring(), &params.a_bar_prime_rows, nu, nu)?;
        validate_ring_matrix_rows(params.descriptor.ring(), &params.a_gadget_rows, nu, w)?;
        Ok(Self {
            descriptor: params.descriptor,
            seed_a_bar: params.seed_a_bar,
            a_bar_prime_rows: params.a_bar_prime_rows,
            a_gadget_rows: params.a_gadget_rows,
        })
    }

    /// Borrows the validated [`Mp12GadgetDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &Mp12GadgetDescriptor {
        &self.descriptor
    }

    /// Borrows the `32`-byte deterministic `A'_bar` expansion seed.
    #[must_use]
    pub const fn seed_a_bar(&self) -> &[u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH] {
        &self.seed_a_bar
    }

    /// Borrows the `ν × ν` `A'_bar` row slice.
    #[must_use]
    pub fn a_bar_prime_rows(&self) -> &[Vec<RingPolynomial>] {
        &self.a_bar_prime_rows
    }

    /// Borrows the `ν × w` `A_{gad}` row slice.
    #[must_use]
    pub fn a_gadget_rows(&self) -> &[Vec<RingPolynomial>] {
        &self.a_gadget_rows
    }

    /// Borrows `row` of `A'_bar` when `row < ν`.
    #[must_use]
    pub fn a_bar_prime_row(&self, row: usize) -> Option<&[RingPolynomial]> {
        self.a_bar_prime_rows.get(row).map(Vec::as_slice)
    }

    /// Borrows `row` of `A_{gad}` when `row < ν`.
    #[must_use]
    pub fn a_gadget_row(&self, row: usize) -> Option<&[RingPolynomial]> {
        self.a_gadget_rows.get(row).map(Vec::as_slice)
    }
}

impl Mp12ErasedRzHintBundle {
    /// Validates `2 × ν` `a1_columns` over `descriptor.ring()` and `z_top` (`μ_0`) / `m2` degrees.
    pub fn try_new(
        params: Mp12ErasedRzHintBundleConstructorParams,
    ) -> Mp12ErasedRzHintBundleTryNewReturn {
        validate_a1_columns(&params.descriptor, &params.a1_columns)?;
        let mu0 = params.descriptor.base_columns();
        if params.z_top.len() != mu0 {
            return Err(Mp12TrapdoorError::MatrixColumnCountMismatch {
                row_index: 0,
                expected_columns: mu0,
                actual_columns: params.z_top.len(),
            });
        }
        let degree = params.descriptor.degree();
        for poly in &params.z_top {
            check_signed_degree_match(degree, poly)?;
        }
        check_signed_degree_match(degree, &params.m2)?;
        Ok(Self {
            descriptor: params.descriptor,
            a1_columns: params.a1_columns,
            z_top: params.z_top,
            m2: params.m2,
        })
    }

    /// Borrows the validated [`Mp12GadgetDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &Mp12GadgetDescriptor {
        &self.descriptor
    }

    /// Returns [`Mp12HintColumnKind::ErasedRzLinearHint`].
    #[must_use]
    pub const fn kind(&self) -> Mp12HintColumnKind {
        Mp12HintColumnKind::ErasedRzLinearHint
    }

    /// Borrows the `2` hint column vectors `A_1 ∈ R_p^{ν × 2}`.
    #[must_use]
    pub fn a1_columns(&self) -> &[Vec<RingPolynomial>] {
        &self.a1_columns
    }

    /// Borrows column `col` (`0` or `1`) of `A_1`.
    #[must_use]
    pub fn a1_column(&self, col: usize) -> Option<&[RingPolynomial]> {
        self.a1_columns.get(col).map(Vec::as_slice)
    }

    /// Borrows the exact integer kernel prefix `z_top ∈ R^{μ_0}`.
    #[must_use]
    pub fn z_top(&self) -> &[SignedPolynomial] {
        &self.z_top
    }

    /// Borrows the public second hint coordinate `m_2 ∈ R`.
    #[must_use]
    pub const fn m2(&self) -> &SignedPolynomial {
        &self.m2
    }
}

impl Mp12PlantedBezoutHintBundle {
    /// Validates `2 × ν` `a1_columns` over `descriptor.ring()` and `d_tilde` (`μ_0`), Bézout, and Gram degrees.
    pub fn try_new(
        params: Mp12PlantedBezoutHintBundleConstructorParams,
    ) -> Mp12PlantedBezoutHintBundleTryNewReturn {
        validate_a1_columns(&params.descriptor, &params.a1_columns)?;
        let mu0 = params.descriptor.base_columns();
        if params.d_tilde.len() != mu0 {
            return Err(Mp12TrapdoorError::MatrixColumnCountMismatch {
                row_index: 0,
                expected_columns: mu0,
                actual_columns: params.d_tilde.len(),
            });
        }
        let degree = params.descriptor.degree();
        for poly in &params.d_tilde {
            check_signed_degree_match(degree, poly)?;
        }
        check_signed_degree_match(degree, &params.bezout_one_plus_fg)?;
        check_signed_degree_match(degree, &params.bezout_f)?;
        check_signed_degree_match(degree, &params.gram_polynomial)?;
        Ok(Self {
            descriptor: params.descriptor,
            a1_columns: params.a1_columns,
            d_tilde: params.d_tilde,
            bezout_one_plus_fg: params.bezout_one_plus_fg,
            bezout_f: params.bezout_f,
            gram_polynomial: params.gram_polynomial,
        })
    }

    /// Borrows the validated [`Mp12GadgetDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &Mp12GadgetDescriptor {
        &self.descriptor
    }

    /// Returns [`Mp12HintColumnKind::PlantedBezoutHint`].
    #[must_use]
    pub const fn kind(&self) -> Mp12HintColumnKind {
        Mp12HintColumnKind::PlantedBezoutHint
    }

    /// Borrows the `2` hint column vectors `[a_{μ_0 + 1}, a_{μ_0 + 2}] ∈ R_p^{ν × 2}`.
    #[must_use]
    pub fn a1_columns(&self) -> &[Vec<RingPolynomial>] {
        &self.a1_columns
    }

    /// Borrows column `col` (`0` or `1`) of `A_1`.
    #[must_use]
    pub fn a1_column(&self, col: usize) -> Option<&[RingPolynomial]> {
        self.a1_columns.get(col).map(Vec::as_slice)
    }

    /// Borrows the short ternary kernel prefix `d̃ ∈ R^{μ_0}`.
    #[must_use]
    pub fn d_tilde(&self) -> &[SignedPolynomial] {
        &self.d_tilde
    }

    /// Borrows `1 + f * g ∈ R`.
    #[must_use]
    pub const fn bezout_one_plus_fg(&self) -> &SignedPolynomial {
        &self.bezout_one_plus_fg
    }

    /// Borrows `f ∈ R`.
    #[must_use]
    pub const fn bezout_f(&self) -> &SignedPolynomial {
        &self.bezout_f
    }

    /// Borrows the self-adjoint Gram polynomial `g_d ∈ R`.
    #[must_use]
    pub const fn gram_polynomial(&self) -> &SignedPolynomial {
        &self.gram_polynomial
    }
}
