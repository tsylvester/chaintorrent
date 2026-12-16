//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::DiscreteGaussianError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::DiscreteGaussianError;

impl Display for DiscreteGaussianError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownDistributionKindName { unrecognized_name } => {
                write!(
                    f,
                    "unrecognized discrete distribution kind name '{unrecognized_name}'"
                )
            }
            Self::WidthDenominatorOutOfBounds {
                min_denominator,
                max_denominator,
                actual_denominator,
            } => write!(
                f,
                "Gaussian width denominator {actual_denominator} outside {min_denominator}..={max_denominator}"
            ),
            Self::WidthOutOfBounds {
                numerator,
                denominator,
                min_numerator,
                min_denominator,
                max_std_dev,
            } => write!(
                f,
                "Gaussian width {numerator}/{denominator} outside [{min_numerator}/{min_denominator}, {max_std_dev}]"
            ),
            Self::CosetCenterDenominatorOutOfBounds {
                min_denominator,
                max_denominator,
                actual_denominator,
            } => write!(
                f,
                "coset center denominator {actual_denominator} outside {min_denominator}..={max_denominator}"
            ),
            Self::CosetCenterNumeratorMinOverflow => write!(
                f,
                "coset center secret numerator equals disallowed i128::MIN"
            ),
            Self::ScalarBatchCountOutOfBounds {
                min_count,
                max_count,
                actual_count,
            } => write!(
                f,
                "coset scalar batch count {actual_count} outside {min_count}..={max_count}"
            ),
            Self::ScalarSampleMinOverflow { index } => write!(
                f,
                "coset scalar sample at index {index} equals disallowed i64::MIN"
            ),
            Self::SeedByteLengthOutOfBounds {
                min_byte_length,
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "sampler seed declared byte length {actual_byte_length} outside {min_byte_length}..={max_byte_length}"
            ),
            Self::EmptyDomainTag => write!(f, "sampler domain tag must not be empty"),
            Self::DomainTagExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "sampler domain tag byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::TranscriptContextExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "sampler transcript context byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ModuleDimensionOutOfBounds {
                min_dimension,
                max_dimension,
                actual_dimension,
            } => write!(
                f,
                "module vector dimension {actual_dimension} outside {min_dimension}..={max_dimension}"
            ),
            Self::TernaryWeightExceedsDegree {
                degree,
                max_weight,
                actual_weight,
            } => write!(
                f,
                "fixed-weight ternary weight {actual_weight} exceeds {} maximum {max_weight}",
                degree.name()
            ),
            Self::CosetCenterCountMismatch {
                expected_count,
                actual_count,
            } => write!(
                f,
                "coset center count {actual_count} does not match expected degree count {expected_count}"
            ),
            Self::CosetSampleOverflow { index } => write!(
                f,
                "shifted 1D coset sample at index {index} overflowed signed i64 range"
            ),
            Self::LatticeRing(err) => Display::fmt(err, f),
        }
    }
}

impl Error for DiscreteGaussianError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::LatticeRing(err) => Some(err),
            Self::UnknownDistributionKindName { .. }
            | Self::WidthDenominatorOutOfBounds { .. }
            | Self::WidthOutOfBounds { .. }
            | Self::CosetCenterDenominatorOutOfBounds { .. }
            | Self::CosetCenterNumeratorMinOverflow
            | Self::ScalarBatchCountOutOfBounds { .. }
            | Self::ScalarSampleMinOverflow { .. }
            | Self::SeedByteLengthOutOfBounds { .. }
            | Self::EmptyDomainTag
            | Self::DomainTagExceedsMaximum { .. }
            | Self::TranscriptContextExceedsMaximum { .. }
            | Self::ModuleDimensionOutOfBounds { .. }
            | Self::TernaryWeightExceedsDegree { .. }
            | Self::CosetCenterCountMismatch { .. }
            | Self::CosetSampleOverflow { .. } => None,
        }
    }
}
