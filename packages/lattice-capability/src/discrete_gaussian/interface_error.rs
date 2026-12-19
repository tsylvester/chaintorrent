//! Secret-free uniquely owned thread-safe [`DiscreteGaussianError`] enum for [`super`].

use crate::ntt_ring::{CyclotomicDegree, LatticeRingError};

#[cfg(doc)]
use super::interface::{
    DiscreteDistributionKind, MAX_BATCH_SCALAR_COUNT, MAX_COSET_CENTER_DENOMINATOR,
    MAX_DOMAIN_TAG_BYTE_LENGTH, MAX_GAUSSIAN_STD_DEV, MAX_GAUSSIAN_WIDTH_DENOMINATOR,
    MAX_SAMPLER_SEED_BYTE_LENGTH, MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH,
    MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR, MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR,
    MIN_SAMPLER_SEED_BYTE_LENGTH,
};
#[cfg(doc)]
use crate::ntt_ring::MAX_MODULE_DIMENSION;

/// Secret-free uniquely owned thread-safe error surface for [`super`] discrete distribution identifiers, rational
/// widths, zeroizing coset/scalar containers, and constant-time Gaussian, coset, `CBD_2`, and ternary samplers.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, E93, E94, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// // Contract: DiscreteGaussianError::fmt renders non-secret structural bounds, counts, degrees, or indices alone.
/// // Arrange: DiscreteGaussianError::TernaryWeightExceedsDegree on Subring128 with actual_weight 200.
/// // Act: format the error via std::fmt::Display.
/// // Assert: formatted message names "d128", max_weight 128, and actual_weight 200 without secret data.
/// use lattice_capability::discrete_gaussian::DiscreteGaussianError;
/// use lattice_capability::ntt_ring::CyclotomicDegree;
///
/// // Arrange
/// let err = DiscreteGaussianError::TernaryWeightExceedsDegree {
///     degree: CyclotomicDegree::Subring128,
///     max_weight: 128,
///     actual_weight: 200,
/// };
///
/// // Act
/// let message = err.to_string();
///
/// // Assert
/// assert!(message.contains("d128") && message.contains("128") && message.contains("200"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscreteGaussianError {
    /// Boundary text matched no closed spelling in [`DiscreteDistributionKind::ALL`].
    UnknownDistributionKindName {
        /// Unrecognized boundary spelling supplied to [`DiscreteDistributionKind::try_from_name`].
        unrecognized_name: String,
    },
    /// Rational Gaussian width denominator was `0` or exceeded [`MAX_GAUSSIAN_WIDTH_DENOMINATOR`].
    WidthDenominatorOutOfBounds {
        /// Minimum allowed rational width denominator (`1`).
        min_denominator: u64,
        /// Maximum allowed rational width denominator ([`MAX_GAUSSIAN_WIDTH_DENOMINATOR`]).
        max_denominator: u64,
        /// Actual denominator supplied.
        actual_denominator: u64,
    },
    /// Rational standard deviation fell outside `[MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR / MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR, MAX_GAUSSIAN_STD_DEV]`.
    WidthOutOfBounds {
        /// Rejected width numerator.
        numerator: u64,
        /// Rejected width denominator.
        denominator: u64,
        /// Minimum standard-deviation ratio numerator ([`MIN_GAUSSIAN_STD_DEV_RATIO_NUMERATOR`]).
        min_numerator: u64,
        /// Minimum standard-deviation ratio denominator ([`MIN_GAUSSIAN_STD_DEV_RATIO_DENOMINATOR`]).
        min_denominator: u64,
        /// Maximum standard deviation ([`MAX_GAUSSIAN_STD_DEV`]).
        max_std_dev: u64,
    },
    /// Rational coset center denominator was `0` or exceeded [`MAX_COSET_CENTER_DENOMINATOR`].
    CosetCenterDenominatorOutOfBounds {
        /// Minimum allowed rational coset center denominator (`1`).
        min_denominator: u64,
        /// Maximum allowed `62`-bit rational coset center denominator ([`MAX_COSET_CENTER_DENOMINATOR`]).
        max_denominator: u64,
        /// Actual denominator supplied.
        actual_denominator: u64,
    },
    /// Secret coset center numerator equaled disallowed `i128::MIN` (value scrubbed and omitted).
    CosetCenterNumeratorMinOverflow,
    /// Scalar batch or coset-center slice length fell outside `1..=MAX_BATCH_SCALAR_COUNT`.
    ScalarBatchCountOutOfBounds {
        /// Minimum allowed batch coordinate count (`1`).
        min_count: usize,
        /// Maximum allowed batch coordinate count ([`MAX_BATCH_SCALAR_COUNT`]).
        max_count: usize,
        /// Actual coordinate count supplied.
        actual_count: usize,
    },
    /// Lowest-index secret scalar sample equaled disallowed `i64::MIN` (value scrubbed and omitted).
    ScalarSampleMinOverflow {
        /// Lowest zero-based offending coordinate index (`0` for single scalar).
        index: usize,
    },
    /// `SecretWrapper` sampler seed declared byte length fell outside `MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH`.
    SeedByteLengthOutOfBounds {
        /// Minimum allowed seed byte length ([`MIN_SAMPLER_SEED_BYTE_LENGTH`]).
        min_byte_length: usize,
        /// Maximum allowed seed byte length ([`MAX_SAMPLER_SEED_BYTE_LENGTH`]).
        max_byte_length: usize,
        /// Actual declared byte length on the seed form descriptor.
        actual_byte_length: usize,
    },
    /// Caller `domain_tag` slice was empty.
    EmptyDomainTag,
    /// Caller `domain_tag` slice byte length exceeded [`MAX_DOMAIN_TAG_BYTE_LENGTH`].
    DomainTagExceedsMaximum {
        /// Maximum allowed domain-tag byte length ([`MAX_DOMAIN_TAG_BYTE_LENGTH`]).
        max_byte_length: usize,
        /// Actual domain-tag byte length supplied.
        actual_byte_length: usize,
    },
    /// Public `transcript_context` byte length exceeded [`MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH`].
    TranscriptContextExceedsMaximum {
        /// Maximum allowed transcript-context byte length ([`MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH`]).
        max_byte_length: usize,
        /// Actual transcript-context byte length supplied.
        actual_byte_length: usize,
    },
    /// Requested polynomial vector count fell outside `1..=MAX_MODULE_DIMENSION`.
    ModuleDimensionOutOfBounds {
        /// Minimum allowed module vector dimension (`1`).
        min_dimension: usize,
        /// Maximum allowed module vector dimension ([`MAX_MODULE_DIMENSION`]).
        max_dimension: usize,
        /// Actual polynomial count requested.
        actual_dimension: usize,
    },
    /// Fixed-weight ternary Hamming weight exceeded `degree.degree()`.
    TernaryWeightExceedsDegree {
        /// Target cyclotomic degree `d`.
        degree: CyclotomicDegree,
        /// Maximum valid Hamming weight (`degree.degree()`).
        max_weight: usize,
        /// Actual Hamming weight requested.
        actual_weight: usize,
    },
    /// Coset-center slice length supplied to `sample_coset_polynomial` disagreed with `degree.degree()`.
    CosetCenterCountMismatch {
        /// Required coset-center count (`256` or `128`).
        expected_count: usize,
        /// Actual coset-center slice length supplied.
        actual_count: usize,
    },
    /// Lowest-index shifted 1D coset draw `floor_center + offset` overflowed `(-i64::MAX)..=i64::MAX` (secret omitted).
    CosetSampleOverflow {
        /// Lowest zero-based offending coordinate index.
        index: usize,
    },
    /// Polynomial construction failed in [`crate::ntt_ring`].
    LatticeRing(LatticeRingError),
}
