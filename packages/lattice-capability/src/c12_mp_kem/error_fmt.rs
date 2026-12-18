//! Secret-free `Display`/`Debug` formatting, `std::error::Error` source delegation, infallible constructors,
//! move-only recovery extractors, and `test-support` equality for [`super::C12MpKemError`],
//! [`super::C12MpSingleUseCoinError`], and [`super::C12MpReissueRecoveryError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    C12MpKemError, C12MpReissueRecoveryError, C12MpReissueRecoveryErrorConstructorParams,
    C12MpSingleUseCoinError, C12MpSingleUseCoinErrorConstructorParams, RecoveredReissueInputs,
};

impl Display for C12MpKemError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownSecurityCategoryName { unrecognized_name } => write!(
                f,
                "unrecognized C12-MP security category name '{unrecognized_name}'"
            ),
            Self::UnknownPresetProfileName { unrecognized_name } => write!(
                f,
                "unrecognized C12-MP preset profile name '{unrecognized_name}'"
            ),
            Self::UnknownCapsuleNoiseKindName { unrecognized_name } => write!(
                f,
                "unrecognized C12-MP capsule noise kind name '{unrecognized_name}'"
            ),
            Self::UnknownReissuePurposeName { unrecognized_name } => write!(
                f,
                "unrecognized C12-MP reissue purpose name '{unrecognized_name}'"
            ),
            Self::UnknownComponentKindName { unrecognized_name } => write!(
                f,
                "unrecognized C12-MP component kind name '{unrecognized_name}'"
            ),
            Self::Primary256DegreeRequired { actual_degree } => write!(
                f,
                "C12-MP requires Primary256 cyclotomic degree, received {}",
                actual_degree.name()
            ),
            Self::RankOutOfBounds {
                min_rank,
                max_rank,
                actual_rank,
            } => write!(
                f,
                "C12-MP module rank {actual_rank} falls outside [{min_rank}, {max_rank}]"
            ),
            Self::NonLatticeCredentialForm { credential_form } => write!(
                f,
                "credential form {} carries no Module-LWE lattice capability",
                credential_form.name()
            ),
            Self::CategoryCredentialFormMismatch {
                security_category,
                credential_form,
            } => write!(
                f,
                "C12-MP security category {} does not admit credential form {}",
                security_category.name(),
                credential_form.name()
            ),
            Self::HintKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "C12-MP hint kind {} does not match expected {}",
                actual_kind.name(),
                expected_kind.name()
            ),
            Self::ReissueWidthMismatch {
                sale_numerator,
                sale_denominator,
                reissue_numerator,
                reissue_denominator,
            } => write!(
                f,
                "ErasedRz 2 * reissue_width (2 * {reissue_numerator}/{reissue_denominator}) does not equal sale_width ({sale_numerator}/{sale_denominator})"
            ),
            Self::CapsuleBitWidthOutOfBounds {
                component,
                min_bits,
                max_bits,
                actual_bits,
            } => write!(
                f,
                "C12-MP {} bit width {actual_bits} falls outside [{min_bits}, {max_bits}]",
                component.name()
            ),
            Self::ComponentByteLengthOutOfBounds {
                component,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "C12-MP {} byte length {actual_bytes} falls outside [{min_bytes}, {max_bytes}]",
                component.name()
            ),
            Self::ZeroComponentMaterial { component } => write!(
                f,
                "C12-MP component {} must not be all-zero",
                component.name()
            ),
            Self::InvariantThresholdInvalid => {
                write!(
                    f,
                    "C12-MP invariant bounds are zero, unordered, or exceed mod-p / packing ceilings"
                )
            }
            Self::ParameterDescriptorMismatch => {
                write!(
                    f,
                    "C12-MP operands disagree on parameter descriptor or seed_a_bar"
                )
            }
            Self::IdentityScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "C12-MP identity scope {} does not match expected {}",
                actual_scope.name(),
                expected_scope.name()
            ),
            Self::HolderAssistedGrantRefusedForScope { scope } => write!(
                f,
                "C12-MP holder-assisted grant emission is refused for identity scope {}",
                scope.name()
            ),
            Self::SingleUseCoinNotSecret { actual_kind } => write!(
                f,
                "C12-MP single-use sampling coin must carry secret payload kind, received {}",
                actual_kind.name()
            ),
            Self::SeedByteLengthOutOfBounds {
                min_byte_length,
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "C12-MP sampling coin byte length {actual_byte_length} falls outside [{min_byte_length}, {max_byte_length}]"
            ),
            Self::EmptyDomainTag => write!(f, "C12-MP caller domain_tag must not be empty"),
            Self::DomainTagExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "C12-MP caller domain_tag byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ContextExceedsMaximum {
                max_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "C12-MP context byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::PackedHeaderInvalid { component } => write!(
                f,
                "C12-MP packed header for {} is malformed or carries invalid framing",
                component.name()
            ),
            Self::PolynomialCountMismatch {
                component,
                expected_count,
                actual_count,
            } => write!(
                f,
                "C12-MP {} polynomial count {actual_count} does not match expected {expected_count}",
                component.name()
            ),
            Self::AHeadInfinityBoundExceeded { max_a_head_linf } => write!(
                f,
                "reconstructed C12-MP a_head infinity norm exceeded injectivity bound {max_a_head_linf}"
            ),
            Self::CredentialSyndromeMismatch { row_index } => write!(
                f,
                "C12-MP credential failed A * e == u (mod p) syndrome relation at row {row_index}"
            ),
            Self::CredentialNormBoundExceeded {
                max_linf,
                max_l2_squared,
            } => write!(
                f,
                "C12-MP credential or coset perturbation exceeded norm bounds (max_linf={max_linf}, max_l2_squared={max_l2_squared})"
            ),
            Self::InvariantNormBoundExceeded { hint_kind } => write!(
                f,
                "C12-MP {} exact integer invariant exceeded squared L2 threshold",
                hint_kind.name()
            ),
            Self::ReissueInvariantDrift { hint_kind } => write!(
                f,
                "C12-MP {} exact Z-invariant drifted across reissue",
                hint_kind.name()
            ),
            Self::FoCapsuleCheckFailed => {
                write!(
                    f,
                    "C12-MP 0-byte Fujisaki-Okamoto capsule re-encapsulation check failed"
                )
            }
            Self::LatticeRing(inner) => write!(f, "{inner}"),
            Self::DiscreteGaussian(inner) => write!(f, "{inner}"),
            Self::Mp12Trapdoor(inner) => write!(f, "{inner}"),
            Self::CredentialForms(inner) => write!(f, "{inner}"),
            Self::CapsuleAndKeyForms(inner) => write!(f, "{inner}"),
            Self::SecretWrapper(inner) => write!(f, "{inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "{inner}"),
        }
    }
}

impl Error for C12MpKemError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::LatticeRing(inner) => Some(inner),
            Self::DiscreteGaussian(inner) => Some(inner),
            Self::Mp12Trapdoor(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::CapsuleAndKeyForms(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::UnknownSecurityCategoryName { .. }
            | Self::UnknownPresetProfileName { .. }
            | Self::UnknownCapsuleNoiseKindName { .. }
            | Self::UnknownReissuePurposeName { .. }
            | Self::UnknownComponentKindName { .. }
            | Self::Primary256DegreeRequired { .. }
            | Self::RankOutOfBounds { .. }
            | Self::NonLatticeCredentialForm { .. }
            | Self::CategoryCredentialFormMismatch { .. }
            | Self::HintKindMismatch { .. }
            | Self::ReissueWidthMismatch { .. }
            | Self::CapsuleBitWidthOutOfBounds { .. }
            | Self::ComponentByteLengthOutOfBounds { .. }
            | Self::ZeroComponentMaterial { .. }
            | Self::InvariantThresholdInvalid
            | Self::ParameterDescriptorMismatch
            | Self::IdentityScopeMismatch { .. }
            | Self::HolderAssistedGrantRefusedForScope { .. }
            | Self::SingleUseCoinNotSecret { .. }
            | Self::SeedByteLengthOutOfBounds { .. }
            | Self::EmptyDomainTag
            | Self::DomainTagExceedsMaximum { .. }
            | Self::ContextExceedsMaximum { .. }
            | Self::PackedHeaderInvalid { .. }
            | Self::PolynomialCountMismatch { .. }
            | Self::AHeadInfinityBoundExceeded { .. }
            | Self::CredentialSyndromeMismatch { .. }
            | Self::CredentialNormBoundExceeded { .. }
            | Self::InvariantNormBoundExceeded { .. }
            | Self::ReissueInvariantDrift { .. }
            | Self::FoCapsuleCheckFailed => None,
        }
    }
}

impl C12MpSingleUseCoinError {
    /// Infallibly pairs a secret-free [`C12MpKemError`] reason with an unconsumed move-only [`SingleUseWrapper`] coin.
    #[must_use]
    pub fn new(params: C12MpSingleUseCoinErrorConstructorParams) -> Self {
        Self {
            reason: params.reason,
            unconsumed_coin: Box::new(params.unconsumed_coin),
        }
    }

    /// Borrows the secret-free [`C12MpKemError`] refusal reason.
    #[must_use]
    pub const fn reason(&self) -> &C12MpKemError {
        &self.reason
    }

    /// Consumes this pre-effect refusal error and returns the intact unconsumed [`SingleUseWrapper`] coin by move.
    #[must_use]
    pub fn into_unconsumed_coin(self) -> SingleUseWrapper {
        *self.unconsumed_coin
    }
}

impl Debug for C12MpSingleUseCoinError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpSingleUseCoinError")
            .field("reason", &self.reason)
            .field("unconsumed_coin", &*self.unconsumed_coin)
            .finish()
    }
}

impl Display for C12MpSingleUseCoinError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12-MP pre-effect refusal ({}) preserving unconsumed {}",
            self.reason, *self.unconsumed_coin
        )
    }
}

impl Error for C12MpSingleUseCoinError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpSingleUseCoinError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && *self.unconsumed_coin == *other.unconsumed_coin
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpSingleUseCoinError {}

impl C12MpReissueRecoveryError {
    /// Infallibly pairs a secret-free [`C12MpKemError`] reason with unconsumed [`RecoveredReissueInputs`].
    #[must_use]
    pub fn new(params: C12MpReissueRecoveryErrorConstructorParams) -> Self {
        Self {
            reason: params.reason,
            unconsumed: Box::new(params.unconsumed),
        }
    }

    /// Borrows the secret-free [`C12MpKemError`] refusal reason.
    #[must_use]
    pub const fn reason(&self) -> &C12MpKemError {
        &self.reason
    }

    /// Consumes this pre-effect refusal error and recovers both move-only single-use wrappers intact.
    #[must_use]
    pub fn into_unconsumed(self) -> RecoveredReissueInputs {
        *self.unconsumed
    }
}

impl Debug for C12MpReissueRecoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpReissueRecoveryError")
            .field("reason", &self.reason)
            .field("unconsumed", &*self.unconsumed)
            .finish()
    }
}

impl Display for C12MpReissueRecoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12-MP single-use reissue refusal ({}) preserving ({}, {})",
            self.reason, self.unconsumed.single_use_credential, self.unconsumed.reissue_coin
        )
    }
}

impl Error for C12MpReissueRecoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpReissueRecoveryError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && *self.unconsumed == *other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpReissueRecoveryError {}
