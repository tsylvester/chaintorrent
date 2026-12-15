//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::LatticeRingError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::LatticeRingError;

impl Display for LatticeRingError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedCyclotomicDegree { actual_degree } => {
                write!(
                    f,
                    "unsupported cyclotomic degree {actual_degree} (expected 256 or 128)"
                )
            }
            Self::UnknownCyclotomicDegreeName { unrecognized_name } => {
                write!(
                    f,
                    "unrecognized cyclotomic degree name '{unrecognized_name}'"
                )
            }
            Self::ModulusOutOfBounds {
                min_modulus,
                max_modulus,
                actual_modulus,
            } => write!(
                f,
                "prime modulus {actual_modulus} outside {min_modulus}..={max_modulus}"
            ),
            Self::CompositeModulus { modulus } => {
                write!(f, "modulus {modulus} failed deterministic u64 primality")
            }
            Self::IncompatibleModulusSplitting { degree, modulus } => write!(
                f,
                "prime modulus {modulus} incompatible with cyclotomic degree {}",
                degree.name()
            ),
            Self::CrtDegreeMismatch {
                primary_degree,
                auxiliary_degree,
            } => write!(
                f,
                "composite CRT degree mismatch: primary {} vs auxiliary {}",
                primary_degree.name(),
                auxiliary_degree.name()
            ),
            Self::CrtSplittingNotFiveModEight {
                modulus,
                actual_kind,
            } => write!(
                f,
                "composite CRT factor {modulus} carries splitting {} instead of five_mod_eight",
                actual_kind.name()
            ),
            Self::DuplicateCrtPrimes { modulus } => {
                write!(f, "duplicate composite CRT prime factor {modulus}")
            }
            Self::CoefficientCountMismatch {
                expected_count,
                actual_count,
            } => write!(
                f,
                "polynomial coefficient count {actual_count} does not match expected {expected_count}"
            ),
            Self::ResidueExceedsModulus {
                index,
                modulus,
                actual_residue,
            } => write!(
                f,
                "residue {actual_residue} at index {index} >= modulus {modulus}"
            ),
            Self::SignedCoefficientMinOverflow { index } => {
                write!(
                    f,
                    "signed coefficient at index {index} equals disallowed i64::MIN"
                )
            }
            Self::RingDescriptorMismatch {
                expected_degree,
                expected_modulus,
                actual_degree,
                actual_modulus,
            } => write!(
                f,
                "ring descriptor mismatch: expected ({}, {expected_modulus}), got ({}, {actual_modulus})",
                expected_degree.name(),
                actual_degree.name()
            ),
            Self::CrtDescriptorMismatch {
                expected_primary,
                expected_auxiliary,
                actual_primary,
                actual_auxiliary,
            } => write!(
                f,
                "composite CRT descriptor mismatch: expected ({expected_primary}, {expected_auxiliary}), got ({actual_primary}, {actual_auxiliary})"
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
            Self::ScalarExceedsModulus {
                modulus,
                actual_scalar,
            } => write!(f, "scalar {actual_scalar} >= modulus {modulus}"),
            Self::SignedArithmeticOverflow { operation, index } => write!(
                f,
                "signed ring operation {} overflowed at coefficient index {index}",
                operation.name()
            ),
            Self::NormSquaredOverflow {
                polynomial_index,
                coefficient_index,
            } => write!(
                f,
                "squared L2 norm overflowed u128 at polynomial {polynomial_index}, coefficient {coefficient_index}"
            ),
            Self::NormBoundExceeded {
                actual_linf,
                max_linf,
                actual_l2_squared,
                max_l2_squared,
            } => write!(
                f,
                "norm bound exceeded: linf {actual_linf} (max {max_linf}), l2_squared {actual_l2_squared} (max {max_l2_squared})"
            ),
            Self::ModuleDimensionOutOfBounds {
                min_dimension,
                max_dimension,
                actual_dimension,
            } => write!(
                f,
                "module vector dimension {actual_dimension} outside {min_dimension}..={max_dimension}"
            ),
            Self::VectorLengthMismatch { lhs_len, rhs_len } => {
                write!(
                    f,
                    "module vector length mismatch: lhs {lhs_len} vs rhs {rhs_len}"
                )
            }
            Self::SubringDegreeInvalid {
                expected_degree,
                actual_degree,
            } => write!(
                f,
                "invalid subring degree: expected {}, got {}",
                expected_degree.name(),
                actual_degree.name()
            ),
            Self::RadixLimbCountOutOfBounds {
                min_limbs,
                max_limbs,
                actual_limbs,
            } => write!(
                f,
                "radix-2^18 limb count {actual_limbs} outside {min_limbs}..={max_limbs}"
            ),
            Self::RadixDecompositionOutOfRange { index, limb_count } => write!(
                f,
                "coefficient at index {index} exceeds {limb_count}-limb balanced radix-2^18 range"
            ),
            Self::RadixLimbValueOutOfBounds {
                limb_index,
                coefficient_index,
                min_value,
                max_value,
                actual_value,
            } => write!(
                f,
                "radix-2^18 digit {actual_value} at limb {limb_index}, index {coefficient_index} outside {min_value}..={max_value}"
            ),
            Self::BitWidthOutOfBounds {
                min_bits,
                max_bits,
                actual_bits,
            } => write!(
                f,
                "bit-packing width {actual_bits} outside {min_bits}..={max_bits}"
            ),
            Self::PackedByteLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "packed byte length {actual_bytes} does not match expected {expected_bytes}"
            ),
            Self::BitPackedValueOutOfRange {
                index,
                max_inclusive,
                actual_value,
            } => write!(
                f,
                "bit-packed value {actual_value} at index {index} exceeds maximum {max_inclusive}"
            ),
            Self::SecretBoundOutOfBounds {
                min_bound,
                max_bound,
                actual_bound,
            } => write!(
                f,
                "secret coefficient bound {actual_bound} outside {min_bound}..={max_bound}"
            ),
            Self::SecretMaterialKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "secret material kind mismatch: expected {}, got {}",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::SecretCoefficientOutOfBounds {
                polynomial_index,
                coefficient_index,
                max_abs_bound,
            } => write!(
                f,
                "secret coefficient at polynomial {polynomial_index}, index {coefficient_index} exceeds bound {max_abs_bound}"
            ),
            Self::EndianBoundary(err) => Display::fmt(err, f),
            Self::SecretWrapper(err) => Display::fmt(err, f),
        }
    }
}

impl Error for LatticeRingError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::EndianBoundary(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::UnsupportedCyclotomicDegree { .. }
            | Self::UnknownCyclotomicDegreeName { .. }
            | Self::ModulusOutOfBounds { .. }
            | Self::CompositeModulus { .. }
            | Self::IncompatibleModulusSplitting { .. }
            | Self::CrtDegreeMismatch { .. }
            | Self::CrtSplittingNotFiveModEight { .. }
            | Self::DuplicateCrtPrimes { .. }
            | Self::CoefficientCountMismatch { .. }
            | Self::ResidueExceedsModulus { .. }
            | Self::SignedCoefficientMinOverflow { .. }
            | Self::RingDescriptorMismatch { .. }
            | Self::CrtDescriptorMismatch { .. }
            | Self::DegreeMismatch { .. }
            | Self::ScalarExceedsModulus { .. }
            | Self::SignedArithmeticOverflow { .. }
            | Self::NormSquaredOverflow { .. }
            | Self::NormBoundExceeded { .. }
            | Self::ModuleDimensionOutOfBounds { .. }
            | Self::VectorLengthMismatch { .. }
            | Self::SubringDegreeInvalid { .. }
            | Self::RadixLimbCountOutOfBounds { .. }
            | Self::RadixDecompositionOutOfRange { .. }
            | Self::RadixLimbValueOutOfBounds { .. }
            | Self::BitWidthOutOfBounds { .. }
            | Self::PackedByteLengthMismatch { .. }
            | Self::BitPackedValueOutOfRange { .. }
            | Self::SecretBoundOutOfBounds { .. }
            | Self::SecretMaterialKindMismatch { .. }
            | Self::SecretCoefficientOutOfBounds { .. } => None,
        }
    }
}
