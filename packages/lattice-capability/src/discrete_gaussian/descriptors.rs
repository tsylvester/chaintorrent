//! Closed distribution identifier methods, `gcd`-canonicalized [`super::GaussianWidth`] validation, and
//! zeroize-on-drop redacted secret coset center and scalar sample implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::interface::{
    CosetScalarSample, CosetScalarSampleConstructorParams, CosetScalarSampleTryNewReturn,
    CosetScalarSamples, CosetScalarSamplesConstructorParams, CosetScalarSamplesTryNewReturn,
    DIRECT_CDF_MAX_STD_DEV, DiscreteDistributionKind, DiscreteDistributionKindTryFromNameReturn,
    DiscreteGaussianError, GAUSSIAN_TAILCUT_MULTIPLIER, GaussianWidth,
    GaussianWidthConstructorParams, GaussianWidthTryNewReturn, MAX_BATCH_SCALAR_COUNT,
    MAX_COSET_CENTER_DENOMINATOR, MAX_GAUSSIAN_STD_DEV, MAX_GAUSSIAN_WIDTH_DENOMINATOR,
    MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR, MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
    RationalCosetCenter, RationalCosetCenterConstructorParams, RationalCosetCenterTryNewReturn,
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

impl DiscreteDistributionKind {
    /// Returns the total canonical lowercase snake-case spelling for this closed distribution kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroCenteredGaussian => "zero_centered_gaussian",
            Self::IntegerCosetGaussian => "integer_coset_gaussian",
            Self::CenteredBinomialEta2 => "centered_binomial_eta2",
            Self::UniformTernary => "uniform_ternary",
            Self::FixedWeightTernary => "fixed_weight_ternary",
        }
    }

    /// Returns the distinct nonzero `SHAKE256` transcript framing tag (`1_u8..=5_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ZeroCenteredGaussian => 1,
            Self::IntegerCosetGaussian => 2,
            Self::CenteredBinomialEta2 => 3,
            Self::UniformTernary => 4,
            Self::FixedWeightTernary => 5,
        }
    }

    /// Admits boundary text matching a closed canonical spelling in [`DiscreteDistributionKind::ALL`].
    pub fn try_from_name(name: &str) -> DiscreteDistributionKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(DiscreteGaussianError::UnknownDistributionKindName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for DiscreteDistributionKind {
    type Error = DiscreteGaussianError;

    fn try_from(value: &str) -> DiscreteDistributionKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl GaussianWidth {
    /// Validates rational standard deviation bounds (`denominator ∈ 1..=MAX_GAUSSIAN_WIDTH_DENOMINATOR` and
    /// `numerator / denominator ∈ [1/16, 2^{45}]`) via exact `u128` cross-multiplication and canonicalizes by `gcd`.
    pub fn try_new(params: GaussianWidthConstructorParams) -> GaussianWidthTryNewReturn {
        if params.denominator == 0 || params.denominator > MAX_GAUSSIAN_WIDTH_DENOMINATOR {
            return Err(DiscreteGaussianError::WidthDenominatorOutOfBounds {
                min_denominator: 1,
                max_denominator: MAX_GAUSSIAN_WIDTH_DENOMINATOR,
                actual_denominator: params.denominator,
            });
        }

        let num_128 = u128::from(params.numerator);
        let den_128 = u128::from(params.denominator);
        let lhs_min = num_128
            .checked_mul(u128::from(MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR))
            .unwrap_or(0);
        let rhs_min = den_128.saturating_mul(u128::from(MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR));
        let rhs_max = den_128
            .checked_mul(u128::from(MAX_GAUSSIAN_STD_DEV))
            .unwrap_or(0);

        if lhs_min < rhs_min || num_128 > rhs_max {
            return Err(DiscreteGaussianError::WidthOutOfBounds {
                numerator: params.numerator,
                denominator: params.denominator,
                min_numerator: MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
                min_denominator: MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR,
                max_std_dev: MAX_GAUSSIAN_STD_DEV,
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

    /// Returns the `gcd`-canonicalized standard-deviation numerator.
    #[must_use]
    pub const fn numerator(&self) -> u64 {
        self.numerator
    }

    /// Returns the `gcd`-canonicalized standard-deviation denominator.
    #[must_use]
    pub const fn denominator(&self) -> u64 {
        self.denominator
    }

    /// Returns `true` when `σ = numerator / denominator <= DIRECT_CDF_MAX_STD_DEV` (`8`).
    #[must_use]
    pub const fn uses_direct_cdf(&self) -> bool {
        let lhs = super::fixed_point_ct::u64_to_u128(self.numerator);
        let rhs = match super::fixed_point_ct::u64_to_u128(DIRECT_CDF_MAX_STD_DEV)
            .checked_mul(super::fixed_point_ct::u64_to_u128(self.denominator))
        {
            Some(prod) => prod,
            None => u128::MAX,
        };
        lhs <= rhs
    }

    /// Returns `ceil(20 * numerator / denominator)` via exact checked `u128` ceiling arithmetic.
    #[must_use]
    pub fn tailcut_abs_bound(&self) -> u64 {
        let scaled =
            u128::from(GAUSSIAN_TAILCUT_MULTIPLIER).saturating_mul(u128::from(self.numerator));
        let denom = u128::from(self.denominator);
        let quot = scaled.checked_div(denom).unwrap_or(0);
        let rem = scaled.checked_rem(denom).unwrap_or(0);
        let ceil_val = if rem == 0 {
            quot
        } else {
            quot.checked_add(1).unwrap_or(quot)
        };
        u64::try_from(ceil_val).unwrap_or(u64::MAX)
    }
}

impl Debug for RationalCosetCenterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RationalCosetCenterConstructorParams")
            .field("denominator", &self.denominator)
            .finish_non_exhaustive()
    }
}

impl RationalCosetCenter {
    /// Validates `denominator ∈ 1..=MAX_COSET_CENTER_DENOMINATOR` and `numerator != i128::MIN`, scrubbing
    /// `params.numerator` in place before returning on refusal or transfer into zeroize-on-drop custody.
    pub fn try_new(
        mut params: RationalCosetCenterConstructorParams,
    ) -> RationalCosetCenterTryNewReturn {
        let denominator = params.denominator;
        if denominator == 0 || denominator > MAX_COSET_CENTER_DENOMINATOR {
            params.numerator.zeroize();
            return Err(DiscreteGaussianError::CosetCenterDenominatorOutOfBounds {
                min_denominator: 1,
                max_denominator: MAX_COSET_CENTER_DENOMINATOR,
                actual_denominator: denominator,
            });
        }
        if bool::from(params.numerator.ct_eq(&i128::MIN)) {
            params.numerator.zeroize();
            return Err(DiscreteGaussianError::CosetCenterNumeratorMinOverflow);
        }
        let numerator = params.numerator;
        params.numerator.zeroize();
        Ok(Self {
            numerator,
            denominator,
        })
    }

    /// Returns the secret signed numerator in `(-i128::MAX)..=i128::MAX`.
    #[must_use]
    pub const fn numerator(&self) -> i128 {
        self.numerator
    }

    /// Returns the non-secret positive denominator in `1..=MAX_COSET_CENTER_DENOMINATOR`.
    #[must_use]
    pub const fn denominator(&self) -> u64 {
        self.denominator
    }
}

impl Debug for RationalCosetCenter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RationalCosetCenter")
            .field("denominator", &self.denominator)
            .finish()
    }
}

impl Display for RationalCosetCenter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "RationalCosetCenter(<redacted>/{})", self.denominator)
    }
}

impl Drop for RationalCosetCenter {
    fn drop(&mut self) {
        self.numerator.zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_i128(self.numerator);
    }
}

impl ZeroizeOnDrop for RationalCosetCenter {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for RationalCosetCenter {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.denominator.ct_eq(&other.denominator) & self.numerator.ct_eq(&other.numerator)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RationalCosetCenter {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RationalCosetCenter {}

impl Debug for CosetScalarSampleConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CosetScalarSampleConstructorParams")
            .finish_non_exhaustive()
    }
}

impl CosetScalarSample {
    /// Rejects `i64::MIN` and takes zeroize-on-drop custody of `value`, scrubbing `params.value` in place.
    pub fn try_new(
        mut params: CosetScalarSampleConstructorParams,
    ) -> CosetScalarSampleTryNewReturn {
        if bool::from(params.value.ct_eq(&i64::MIN)) {
            params.value.zeroize();
            return Err(DiscreteGaussianError::ScalarSampleMinOverflow { index: 0 });
        }
        let value = params.value;
        params.value.zeroize();
        Ok(Self { value })
    }

    /// Returns the sampled secret integer in `(-i64::MAX)..=i64::MAX`.
    #[must_use]
    pub const fn value(&self) -> i64 {
        self.value
    }
}

impl Debug for CosetScalarSample {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CosetScalarSample").finish()
    }
}

impl Display for CosetScalarSample {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "CosetScalarSample(<redacted>)")
    }
}

impl Drop for CosetScalarSample {
    fn drop(&mut self) {
        self.value.zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_i64_scalar(self.value);
    }
}

impl ZeroizeOnDrop for CosetScalarSample {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for CosetScalarSample {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.value.ct_eq(&other.value)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CosetScalarSample {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CosetScalarSample {}

impl Debug for CosetScalarSamplesConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CosetScalarSamplesConstructorParams")
            .field("sample_count", &self.samples.len())
            .finish()
    }
}

impl CosetScalarSamples {
    /// Validates `samples.len() ∈ 1..=MAX_BATCH_SCALAR_COUNT` and scans the full slice in constant time to reject
    /// `i64::MIN` at the lowest offending index, scrubbing `params.samples` in place on refusal.
    pub fn try_new(
        mut params: CosetScalarSamplesConstructorParams,
    ) -> CosetScalarSamplesTryNewReturn {
        let actual_count = params.samples.len();
        if actual_count == 0 || actual_count > MAX_BATCH_SCALAR_COUNT {
            params.samples.as_mut_slice().zeroize();
            params.samples.zeroize();
            return Err(DiscreteGaussianError::ScalarBatchCountOutOfBounds {
                min_count: 1,
                max_count: MAX_BATCH_SCALAR_COUNT,
                actual_count,
            });
        }

        let mut found_bad = Choice::from(0_u8);
        let mut first_bad_idx = 0_u64;
        for (idx, &sample) in params.samples.iter().enumerate() {
            let is_min = sample.ct_eq(&i64::MIN);
            let record_here = is_min & !found_bad;
            let idx_u64 = u64::try_from(idx).unwrap_or(0);
            first_bad_idx = u64::conditional_select(&first_bad_idx, &idx_u64, record_here);
            found_bad |= is_min;
        }
        if bool::from(found_bad) {
            params.samples.as_mut_slice().zeroize();
            params.samples.zeroize();
            let index = usize::try_from(first_bad_idx).unwrap_or(0);
            return Err(DiscreteGaussianError::ScalarSampleMinOverflow { index });
        }

        Ok(Self {
            samples: params.samples,
        })
    }

    /// Borrows the secret integer sample slice (`1..=MAX_BATCH_SCALAR_COUNT`).
    #[must_use]
    pub fn samples(&self) -> &[i64] {
        &self.samples
    }

    /// Returns the number of scalar samples in this batch (`1..=MAX_BATCH_SCALAR_COUNT`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Returns `true` when the batch holds zero samples (always `false` on validated instances).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }
}

impl Debug for CosetScalarSamples {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CosetScalarSamples")
            .field("sample_count", &self.samples.len())
            .finish()
    }
}

impl Display for CosetScalarSamples {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "CosetScalarSamples(len={})", self.samples.len())
    }
}

impl Drop for CosetScalarSamples {
    fn drop(&mut self) {
        self.samples.as_mut_slice().zeroize();
        #[cfg(test)]
        super::test::observe_scrubbed_i64_slice(&self.samples);
        self.samples.zeroize();
    }
}

impl ZeroizeOnDrop for CosetScalarSamples {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for CosetScalarSamples {
    fn ct_eq(&self, other: &Self) -> Choice {
        let len_match = self.samples.len().ct_eq(&other.samples.len());
        let min_len = self.samples.len().min(other.samples.len());
        let mut acc = Choice::from(1_u8);
        for (lhs, rhs) in self
            .samples
            .iter()
            .take(min_len)
            .zip(other.samples.iter().take(min_len))
        {
            acc &= lhs.ct_eq(rhs);
        }
        len_match & acc
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CosetScalarSamples {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CosetScalarSamples {}
