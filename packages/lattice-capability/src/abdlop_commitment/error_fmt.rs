//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::AbdlopCommitmentError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::AbdlopCommitmentError;

impl Display for AbdlopCommitmentError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownBindingRegimeName { unrecognized_name } => {
                write!(
                    f,
                    "unrecognized ABDLOP binding regime name '{unrecognized_name}'"
                )
            }
            Self::UnknownFiatShamirStageName { unrecognized_name } => {
                write!(
                    f,
                    "unrecognized E84 Fiat-Shamir stage name '{unrecognized_name}'"
                )
            }
            Self::UnknownRejectionModeName { unrecognized_name } => {
                write!(
                    f,
                    "unrecognized rejection-sampling mode name '{unrecognized_name}'"
                )
            }
            Self::ModulusSplittingNotFiveModEight {
                modulus,
                actual_kind,
            } => write!(
                f,
                "commitment prime modulus {modulus} carries splitting {} instead of five_mod_eight",
                actual_kind.name()
            ),
            Self::ModulusRingMismatch {
                expected_degree,
                expected_modulus,
                actual_degree,
                actual_modulus,
            } => write!(
                f,
                "commitment modulus ring mismatch: expected ({}, {expected_modulus}), got ({}, {actual_modulus})",
                expected_degree.name(),
                actual_degree.name()
            ),
            Self::AjtaiRowCountOutOfBounds {
                min_rows,
                max_rows,
                actual_rows,
            } => write!(
                f,
                "Ajtai row count {actual_rows} outside {min_rows}..={max_rows}"
            ),
            Self::AjtaiColCountOutOfBounds {
                min_cols,
                max_cols,
                actual_cols,
            } => write!(
                f,
                "Ajtai column count {actual_cols} outside {min_cols}..={max_cols}"
            ),
            Self::BdlopRowCountOutOfBounds {
                max_rows,
                actual_rows,
            } => write!(
                f,
                "BDLOP row count {actual_rows} exceeds maximum {max_rows}"
            ),
            Self::RandomnessColCountOutOfBounds {
                min_cols,
                max_cols,
                actual_cols,
            } => write!(
                f,
                "randomness column count {actual_cols} outside {min_cols}..={max_cols}"
            ),
            Self::RandomnessBoundOutOfBounds {
                min_bound,
                max_bound,
                actual_bound,
            } => write!(
                f,
                "randomness bound nu {actual_bound} outside {min_bound}..={max_bound}"
            ),
            Self::CompressionForbiddenInRegimeA {
                d_cut_bits,
                gamma_cut,
            } => write!(
                f,
                "compression (d_cut_bits={d_cut_bits}, gamma_cut={gamma_cut}) forbidden in statistically_binding_regime_a"
            ),
            Self::StatisticalBindingBoundMissing => {
                write!(
                    f,
                    "statistically_binding_regime_a requires positive stat_binding_b_bar"
                )
            }
            Self::StatisticalBindingThresholdViolated {
                b_bar,
                ajtai_rows_n,
                ajtai_cols_m1,
                randomness_cols_m2,
                modulus,
            } => write!(
                f,
                "S38 statistical-binding threshold violated for (B_bar={b_bar}, n={ajtai_rows_n}, m1={ajtai_cols_m1}, m2={randomness_cols_m2}, q={modulus})"
            ),
            Self::CutBitWidthOutOfBounds {
                max_bits,
                actual_bits,
            } => write!(
                f,
                "Power2Round cut bit width {actual_bits} exceeds maximum {max_bits}"
            ),
            Self::InvalidCompressionDivisor { gamma_cut, modulus } => write!(
                f,
                "compression divisor gamma_cut={gamma_cut} invalid for commitment modulus {modulus}"
            ),
            Self::ChallengeKappaOutOfBounds {
                min_kappa,
                max_kappa,
                smallest_prime_factor,
                actual_kappa,
            } => write!(
                f,
                "challenge kappa {actual_kappa} outside {min_kappa}..={max_kappa} or 2*kappa >= {smallest_prime_factor}"
            ),
            Self::ChallengeEtaOutOfBounds {
                min_eta,
                max_eta,
                actual_eta,
            } => write!(
                f,
                "challenge operator-norm bound eta {actual_eta} outside {min_eta}..={max_eta}"
            ),
            Self::ProjectionRowsInvalid {
                degree,
                max_rows,
                actual_rows,
            } => write!(
                f,
                "projection row count {actual_rows} invalid for degree {} (max {max_rows})",
                degree.name()
            ),
            Self::ProjectedColumnsInvalid {
                degree,
                max_columns,
                actual_columns,
            } => write!(
                f,
                "projected column count {actual_columns} invalid for degree {} (max {max_columns})",
                degree.name()
            ),
            Self::GarbageBoostLambdaInvalid {
                min_lambda,
                max_lambda,
                actual_lambda,
            } => write!(
                f,
                "garbage boost lambda {actual_lambda} must be even in {min_lambda}..={max_lambda}"
            ),
            Self::NormCeilingZero => {
                write!(f, "squared Euclidean L2 response ceilings must be nonzero")
            }
            Self::SeedByteLengthOutOfBounds {
                min_byte_length,
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "sampler seed byte length {actual_byte_length} outside {min_byte_length}..={max_byte_length}"
            ),
            Self::EmptyDomainTag => write!(f, "domain separation tag must not be empty"),
            Self::DomainTagExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "domain separation tag byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::TranscriptBytesOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "transcript byte slice length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::VectorLengthMismatch {
                expected_length,
                actual_length,
            } => write!(
                f,
                "polynomial vector length {actual_length} does not match expected {expected_length}"
            ),
            Self::MatrixDimensionMismatch {
                expected_rows,
                expected_columns,
                actual_rows,
                actual_columns,
            } => write!(
                f,
                "matrix dimensions ({actual_rows}, {actual_columns}) do not match expected ({expected_rows}, {expected_columns})"
            ),
            Self::DegreeMismatch {
                expected_degree,
                actual_degree,
            } => write!(
                f,
                "cyclotomic degree mismatch: expected {}, got {}",
                expected_degree.name(),
                actual_degree.name()
            ),
            Self::SecretRandomnessBoundExceeded {
                polynomial_index,
                coefficient_index,
                max_abs_bound,
            } => write!(
                f,
                "secret randomness coefficient at polynomial {polynomial_index}, index {coefficient_index} exceeds bound {max_abs_bound}"
            ),
            Self::RejectionSampleAborted { mode } => {
                write!(f, "rejection sampling aborted under mode {}", mode.name())
            }
            Self::OpeningNormExceeded {
                max_l2_squared,
                actual_l2_squared,
            } => write!(
                f,
                "opening squared L2 norm {actual_l2_squared} exceeds ceiling {max_l2_squared}"
            ),
            Self::HintCoefficientOutOfBounds {
                polynomial_index,
                coefficient_index,
                min_hint,
                max_hint,
                actual_hint,
            } => write!(
                f,
                "compression hint {actual_hint} at polynomial {polynomial_index}, index {coefficient_index} outside {min_hint}..={max_hint}"
            ),
            Self::OpeningRelationMismatch => {
                write!(f, "ABDLOP commitment opening verification relation failed")
            }
            Self::ExactClaimCountOutOfBounds {
                min_claims,
                max_claims,
                actual_claims,
            } => write!(
                f,
                "exact norm claim count {actual_claims} outside {min_claims}..={max_claims}"
            ),
            Self::WrapFreeModulusTooSmall {
                bound_squared,
                projection_l2_bound_squared,
                modulus,
            } => write!(
                f,
                "wrap-free integer lifting condition 3*{bound_squared} + {projection_l2_bound_squared} < {modulus} violated"
            ),
            Self::ExactNormBoundExceeded { max_l2_squared } => write!(
                f,
                "secret witness squared L2 norm exceeds exact bound {max_l2_squared}"
            ),
            Self::InvalidBimodalSign { actual_sign } => {
                write!(f, "bimodal projection sign {actual_sign} must be -1 or 1")
            }
            Self::ProjectionNormExceeded {
                max_l2_squared,
                actual_l2_squared,
            } => write!(
                f,
                "projected range squared L2 norm {actual_l2_squared} exceeds ceiling {max_l2_squared}"
            ),
            Self::GarbageMaskNonZeroAnchor {
                polynomial_index,
                coefficient_index,
            } => write!(
                f,
                "garbage mask polynomial {polynomial_index} has nonzero anchor at coefficient {coefficient_index}"
            ),
            Self::TraceGarbageEvaluationNonZero {
                polynomial_index,
                coefficient_index,
            } => write!(
                f,
                "trace-packed garbage evaluation polynomial {polynomial_index} nonzero at coefficient {coefficient_index}"
            ),
            Self::ParallelRepetitionForbidden {
                requested_executions,
            } => write!(
                f,
                "outer parallel repetition execution_count={requested_executions} forbidden under QROM (must equal 1)"
            ),
            Self::InvalidStageTransition {
                expected_previous_stage,
                actual_previous_stage,
                target_stage,
            } => write!(
                f,
                "invalid E84 stage transition to {}: expected previous {}, got {}",
                target_stage.name(),
                expected_previous_stage.name(),
                actual_previous_stage.name()
            ),
            Self::EvaluationCountOutOfBounds {
                min_evaluations,
                max_evaluations,
                actual_evaluations,
            } => write!(
                f,
                "evaluation relation count {actual_evaluations} outside {min_evaluations}..={max_evaluations}"
            ),
            Self::QuadraticBatchCountOutOfBounds {
                min_relations,
                max_relations,
                actual_relations,
            } => write!(
                f,
                "batched quadratic relation count {actual_relations} outside {min_relations}..={max_relations}"
            ),
            Self::ChallengeCoefficientOutOfBounds {
                index,
                max_abs_kappa,
                actual_coefficient,
            } => write!(
                f,
                "challenge coefficient {actual_coefficient} at index {index} exceeds kappa={max_abs_kappa}"
            ),
            Self::ChallengeNotConjugateSymmetric { index } => write!(
                f,
                "challenge polynomial violates sigma_{{-1}} conjugation symmetry at index {index}"
            ),
            Self::ChallengeOperatorNormExceeded { max_eta } => write!(
                f,
                "challenge polynomial exceeds exact Lemma 2.15 operator-norm bound eta={max_eta}"
            ),
            Self::ChallengeOperatorNormBudgetExhausted {
                max_trials,
                max_eta,
            } => write!(
                f,
                "exhausted {max_trials} symmetric challenge trials under Lemma 2.15 bound eta={max_eta}"
            ),
            Self::InvalidCommitmentFrameEncoding => {
                write!(
                    f,
                    "decoded commitment FieldFrame header or polynomial arity does not match ABDLOP parameters"
                )
            }
            Self::LatticeRing(err) => Display::fmt(err, f),
            Self::DiscreteGaussian(err) => Display::fmt(err, f),
            Self::CanonicalCodec(err) => Display::fmt(err, f),
            Self::EndianBoundary(err) => Display::fmt(err, f),
        }
    }
}

impl Error for AbdlopCommitmentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::LatticeRing(err) => Some(err),
            Self::DiscreteGaussian(err) => Some(err),
            Self::CanonicalCodec(err) => Some(err),
            Self::EndianBoundary(err) => Some(err),
            Self::UnknownBindingRegimeName { .. }
            | Self::UnknownFiatShamirStageName { .. }
            | Self::UnknownRejectionModeName { .. }
            | Self::ModulusSplittingNotFiveModEight { .. }
            | Self::ModulusRingMismatch { .. }
            | Self::AjtaiRowCountOutOfBounds { .. }
            | Self::AjtaiColCountOutOfBounds { .. }
            | Self::BdlopRowCountOutOfBounds { .. }
            | Self::RandomnessColCountOutOfBounds { .. }
            | Self::RandomnessBoundOutOfBounds { .. }
            | Self::CompressionForbiddenInRegimeA { .. }
            | Self::StatisticalBindingBoundMissing
            | Self::StatisticalBindingThresholdViolated { .. }
            | Self::CutBitWidthOutOfBounds { .. }
            | Self::InvalidCompressionDivisor { .. }
            | Self::ChallengeKappaOutOfBounds { .. }
            | Self::ChallengeEtaOutOfBounds { .. }
            | Self::ProjectionRowsInvalid { .. }
            | Self::ProjectedColumnsInvalid { .. }
            | Self::GarbageBoostLambdaInvalid { .. }
            | Self::NormCeilingZero
            | Self::SeedByteLengthOutOfBounds { .. }
            | Self::EmptyDomainTag
            | Self::DomainTagExceedsMaximum { .. }
            | Self::TranscriptBytesOutOfBounds { .. }
            | Self::VectorLengthMismatch { .. }
            | Self::MatrixDimensionMismatch { .. }
            | Self::DegreeMismatch { .. }
            | Self::SecretRandomnessBoundExceeded { .. }
            | Self::RejectionSampleAborted { .. }
            | Self::OpeningNormExceeded { .. }
            | Self::HintCoefficientOutOfBounds { .. }
            | Self::OpeningRelationMismatch
            | Self::ExactClaimCountOutOfBounds { .. }
            | Self::WrapFreeModulusTooSmall { .. }
            | Self::ExactNormBoundExceeded { .. }
            | Self::InvalidBimodalSign { .. }
            | Self::ProjectionNormExceeded { .. }
            | Self::GarbageMaskNonZeroAnchor { .. }
            | Self::TraceGarbageEvaluationNonZero { .. }
            | Self::ParallelRepetitionForbidden { .. }
            | Self::InvalidStageTransition { .. }
            | Self::EvaluationCountOutOfBounds { .. }
            | Self::QuadraticBatchCountOutOfBounds { .. }
            | Self::ChallengeCoefficientOutOfBounds { .. }
            | Self::ChallengeNotConjugateSymmetric { .. }
            | Self::ChallengeOperatorNormExceeded { .. }
            | Self::ChallengeOperatorNormBudgetExhausted { .. }
            | Self::InvalidCommitmentFrameEncoding => None,
        }
    }
}
