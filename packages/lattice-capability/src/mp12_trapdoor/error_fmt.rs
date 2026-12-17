//! Secret-free `Display`/`Debug` formatting, `std::error::Error` chains, move-only recovery extractors, and
//! `test-support` equality for [`super::Mp12TrapdoorError`], [`super::Mp12SingleUseCoinError`],
//! [`super::RecoveredOnlineSampleInputs`], and [`super::Mp12OnlineSampleError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    Mp12OnlineSampleError, Mp12SingleUseCoinError, Mp12TrapdoorError, RecoveredOnlineSampleInputs,
};

impl Display for Mp12TrapdoorError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownTrapdoorDistributionName { unrecognized_name } => write!(
                f,
                "unrecognized MP12 trapdoor distribution name '{unrecognized_name}'"
            ),
            Self::UnknownHintColumnKindName { unrecognized_name } => write!(
                f,
                "unrecognized MP12 hint-column kind name '{unrecognized_name}'"
            ),
            Self::RankOutOfBounds {
                min_rank,
                max_rank,
                actual_rank,
            } => write!(
                f,
                "MP12 module rank {actual_rank} falls outside [{min_rank}, {max_rank}]"
            ),
            Self::GadgetBaseOutOfBounds {
                min_base,
                max_base,
                modulus,
                actual_base,
            } => write!(
                f,
                "MP12 gadget base {actual_base} falls outside [{min_base}, min({max_base}, {modulus} - 1)]"
            ),
            Self::ExtendedColumnsExceedMaximum {
                max_columns,
                actual_columns,
            } => write!(
                f,
                "MP12 extended parity-matrix columns {actual_columns} exceed maximum {max_columns}"
            ),
            Self::SpectralRatioDenominatorOutOfBounds {
                min_denominator,
                max_denominator,
                actual_denominator,
            } => write!(
                f,
                "spectral ratio denominator {actual_denominator} falls outside [{min_denominator}, {max_denominator}]"
            ),
            Self::SpectralRatioBelowUnity {
                numerator,
                denominator,
            } => write!(
                f,
                "spectral ratio bound {numerator}/{denominator} is strictly below 1"
            ),
            Self::MatrixRowCountMismatch {
                expected_rows,
                actual_rows,
            } => write!(
                f,
                "MP12 matrix row count {actual_rows} does not match expected {expected_rows}"
            ),
            Self::MatrixColumnCountMismatch {
                row_index,
                expected_columns,
                actual_columns,
            } => write!(
                f,
                "MP12 matrix row {row_index} column count {actual_columns} does not match expected {expected_columns}"
            ),
            Self::GadgetDescriptorMismatch {
                expected_degree,
                expected_modulus,
                expected_rank,
                expected_base,
                actual_degree,
                actual_modulus,
                actual_rank,
                actual_base,
            } => write!(
                f,
                "MP12 gadget descriptor ({}, p={}, rank={}, b={}) does not match expected ({}, p={}, rank={}, b={})",
                actual_degree.name(),
                actual_modulus,
                actual_rank,
                actual_base,
                expected_degree.name(),
                expected_modulus,
                expected_rank,
                expected_base
            ),
            Self::SeedABarMismatch => {
                write!(
                    f,
                    "MP12 parity-matrix seed_a_bar does not match trapdoor seed_a_bar"
                )
            }
            Self::SyndromeLengthMismatch {
                expected_rows,
                actual_rows,
            } => write!(
                f,
                "MP12 syndrome length {actual_rows} does not match module rank {expected_rows}"
            ),
            Self::TrapdoorDistributionBoundExceedsMaximum {
                max_abs_bound,
                actual_abs_bound,
            } => write!(
                f,
                "MP12 trapdoor distribution tail bound {actual_abs_bound} exceeds maximum {max_abs_bound}"
            ),
            Self::TrapdoorCoefficientOutOfBounds {
                row_index,
                col_index,
                coeff_index,
                max_abs_bound,
            } => write!(
                f,
                "MP12 trapdoor coefficient at (row={row_index}, col={col_index}, coeff={coeff_index}) exceeds maximum magnitude {max_abs_bound}"
            ),
            Self::SeedByteLengthOutOfBounds {
                min_byte_length,
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "MP12 sampler seed byte length {actual_byte_length} falls outside [{min_byte_length}, {max_byte_length}]"
            ),
            Self::EmptyDomainTag => write!(f, "MP12 caller domain_tag must not be empty"),
            Self::DomainTagExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "MP12 caller domain_tag byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::TranscriptContextExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "MP12 transcript_context byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::BezoutWeightOutOfBounds {
                min_weight,
                max_weight,
                actual_weight,
            } => write!(
                f,
                "Planted-Bezout ternary weight {actual_weight} falls outside [{min_weight}, {max_weight}]"
            ),
            Self::BezoutTrialBudgetOutOfBounds {
                min_trials,
                max_trials,
                actual_trials,
            } => write!(
                f,
                "Planted-Bezout trial budget {actual_trials} falls outside [{min_trials}, {max_trials}]"
            ),
            Self::SpectralFlatnessTrialBudgetExhausted { trials_attempted } => write!(
                f,
                "Planted-Bezout spectral positivity/flatness failed across all {trials_attempted} trials"
            ),
            Self::GadgetWidthBelowSmoothingBound {
                gadget_base,
                width_numerator,
                width_denominator,
            } => write!(
                f,
                "MP12 gadget width {width_numerator}/{width_denominator} falls below smoothing bound sqrt({gadget_base}^2 + 1)"
            ),
            Self::TargetWidthBelowSmoothingBound {
                target_numerator,
                target_denominator,
                gadget_numerator,
                gadget_denominator,
                slot_index,
                pivot_row,
            } => write!(
                f,
                "MP12 target width {target_numerator}/{target_denominator} falls below smoothing bound for gadget width {gadget_numerator}/{gadget_denominator} (slot={slot_index:?}, pivot={pivot_row:?})"
            ),
            Self::TrapdoorRelationInvalid {
                row_index,
                col_index,
            } => write!(
                f,
                "MP12 trapdoor relation A_0 * [R_0; I_w] == G (mod p) failed at (row={row_index}, col={col_index})"
            ),
            Self::HintKernelRelationInvalid { row_index } => write!(
                f,
                "MP12 hint-column homogeneous kernel relation failed at row {row_index}"
            ),
            Self::PackedTrapdoorHeaderInvalid => {
                write!(
                    f,
                    "packed MP12 trapdoor secret wrapper header or form descriptor is invalid"
                )
            }
            Self::LatticeRing(inner) => write!(f, "{inner}"),
            Self::DiscreteGaussian(inner) => write!(f, "{inner}"),
            Self::SecretWrapper(inner) => write!(f, "{inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "{inner}"),
        }
    }
}

impl Error for Mp12TrapdoorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::LatticeRing(inner) => Some(inner),
            Self::DiscreteGaussian(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::UnknownTrapdoorDistributionName { .. }
            | Self::UnknownHintColumnKindName { .. }
            | Self::RankOutOfBounds { .. }
            | Self::GadgetBaseOutOfBounds { .. }
            | Self::ExtendedColumnsExceedMaximum { .. }
            | Self::SpectralRatioDenominatorOutOfBounds { .. }
            | Self::SpectralRatioBelowUnity { .. }
            | Self::MatrixRowCountMismatch { .. }
            | Self::MatrixColumnCountMismatch { .. }
            | Self::GadgetDescriptorMismatch { .. }
            | Self::SeedABarMismatch
            | Self::SyndromeLengthMismatch { .. }
            | Self::TrapdoorDistributionBoundExceedsMaximum { .. }
            | Self::TrapdoorCoefficientOutOfBounds { .. }
            | Self::SeedByteLengthOutOfBounds { .. }
            | Self::EmptyDomainTag
            | Self::DomainTagExceedsMaximum { .. }
            | Self::TranscriptContextExceedsMaximum { .. }
            | Self::BezoutWeightOutOfBounds { .. }
            | Self::BezoutTrialBudgetOutOfBounds { .. }
            | Self::SpectralFlatnessTrialBudgetExhausted { .. }
            | Self::GadgetWidthBelowSmoothingBound { .. }
            | Self::TargetWidthBelowSmoothingBound { .. }
            | Self::TrapdoorRelationInvalid { .. }
            | Self::HintKernelRelationInvalid { .. }
            | Self::PackedTrapdoorHeaderInvalid => None,
        }
    }
}

impl Mp12SingleUseCoinError {
    /// Borrows the secret-free [`Mp12TrapdoorError`] refusal reason.
    #[must_use]
    pub const fn reason(&self) -> &Mp12TrapdoorError {
        &self.reason
    }

    /// Consumes this pre-effect refusal error and returns the intact unconsumed [`SingleUseWrapper`] coin by move.
    #[must_use]
    pub fn into_unconsumed_coin(self) -> SingleUseWrapper {
        *self.unconsumed_coin
    }
}

impl Debug for Mp12SingleUseCoinError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mp12SingleUseCoinError")
            .field("reason", &self.reason)
            .field("unconsumed_coin", &*self.unconsumed_coin)
            .finish()
    }
}

impl Display for Mp12SingleUseCoinError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MP12 single-use sampling refused for {}: {}",
            self.unconsumed_coin.form_descriptor(),
            self.reason
        )
    }
}

impl Error for Mp12SingleUseCoinError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for Mp12SingleUseCoinError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed_coin == other.unconsumed_coin
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for Mp12SingleUseCoinError {}

impl Debug for RecoveredOnlineSampleInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredOnlineSampleInputs")
            .field("perturbation", &self.perturbation)
            .field("online_coin", &self.online_coin)
            .finish()
    }
}

impl Display for RecoveredOnlineSampleInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecoveredOnlineSampleInputs(perturbation={}, online_coin={})",
            self.perturbation,
            self.online_coin.form_descriptor()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RecoveredOnlineSampleInputs {
    fn eq(&self, other: &Self) -> bool {
        self.perturbation == other.perturbation && self.online_coin == other.online_coin
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RecoveredOnlineSampleInputs {}

impl Mp12OnlineSampleError {
    /// Borrows the secret-free [`Mp12TrapdoorError`] refusal reason.
    #[must_use]
    pub const fn reason(&self) -> &Mp12TrapdoorError {
        &self.reason
    }

    /// Consumes this pre-effect refusal error and returns the intact unconsumed [`RecoveredOnlineSampleInputs`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> RecoveredOnlineSampleInputs {
        *self.unconsumed
    }
}

impl Debug for Mp12OnlineSampleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mp12OnlineSampleError")
            .field("reason", &self.reason)
            .field("unconsumed", &*self.unconsumed)
            .finish()
    }
}

impl Display for Mp12OnlineSampleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MP12 online SampleD refused for {}: {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for Mp12OnlineSampleError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for Mp12OnlineSampleError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for Mp12OnlineSampleError {}
