//! `ALL`, canonical spellings, boundary admission (`try_from_name`, `TryFrom<&str>`), and secret-free `Display` / `std::error::Error` implementations for `test-support` contract identifiers and errors in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface_contract::{
    PairingConsumerContractCheck, PairingConsumerContractCheckAdmissionReturn,
    PairingContractDomain, PairingContractDomainAdmissionReturn, PairingContractValidationError,
    PairingMalformedProductSlot, PairingMalformedProductSlotAdmissionReturn,
    PairingProducerContractCheck, PairingProducerContractCheckAdmissionReturn,
    PairingStageConsumerContractError, PairingStageProducerContractError,
};

fn admit_closed_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PairingContractDomain,
    name: &str,
) -> Result<T, PairingContractValidationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(PairingContractValidationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

impl PairingContractDomain {
    /// All closed [`PairingContractDomain`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::ProducerCheck,
        Self::ConsumerCheck,
        Self::MalformedSlot,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ProducerCheck => "producer_check",
            Self::ConsumerCheck => "consumer_check",
            Self::MalformedSlot => "malformed_slot",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingContractDomain::Domain`].
    pub fn try_from_name(name: &str) -> PairingContractDomainAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for PairingContractDomain {
    type Error = PairingContractValidationError;

    fn try_from(value: &str) -> PairingContractDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingProducerContractCheck {
    /// All closed [`PairingProducerContractCheck`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::FoldComputedOutputForms,
        Self::PreparedBootstrapConformance,
        Self::IssuedChallengeConformance,
        Self::WrappedSecretsEnvelopeConformance,
        Self::SyncedReaderSecretsRoundTrip,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FoldComputedOutputForms => "fold_computed_output_forms",
            Self::PreparedBootstrapConformance => "prepared_bootstrap_conformance",
            Self::IssuedChallengeConformance => "issued_challenge_conformance",
            Self::WrappedSecretsEnvelopeConformance => "wrapped_secrets_envelope_conformance",
            Self::SyncedReaderSecretsRoundTrip => "synced_reader_secrets_round_trip",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingContractDomain::ProducerCheck`].
    pub fn try_from_name(name: &str) -> PairingProducerContractCheckAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingContractDomain::ProducerCheck,
            name,
        )
    }
}

impl TryFrom<&str> for PairingProducerContractCheck {
    type Error = PairingContractValidationError;

    fn try_from(value: &str) -> PairingProducerContractCheckAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingConsumerContractCheck {
    /// All closed [`PairingConsumerContractCheck`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::AcceptedRelatedSessionForms,
        Self::UnacceptedDescriptorRefusal,
        Self::AtDeclaredBoundsAcceptance,
        Self::OutsideDeclaredBoundsRefusal,
        Self::MalformedEncodingValueRefusal,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedRelatedSessionForms => "accepted_related_session_forms",
            Self::UnacceptedDescriptorRefusal => "unaccepted_descriptor_refusal",
            Self::AtDeclaredBoundsAcceptance => "at_declared_bounds_acceptance",
            Self::OutsideDeclaredBoundsRefusal => "outside_declared_bounds_refusal",
            Self::MalformedEncodingValueRefusal => "malformed_encoding_value_refusal",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingContractDomain::ConsumerCheck`].
    pub fn try_from_name(name: &str) -> PairingConsumerContractCheckAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingContractDomain::ConsumerCheck,
            name,
        )
    }
}

impl TryFrom<&str> for PairingConsumerContractCheck {
    type Error = PairingContractValidationError;

    fn try_from(value: &str) -> PairingConsumerContractCheckAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingMalformedProductSlot {
    /// All closed [`PairingMalformedProductSlot`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 9] = [
        Self::Principal,
        Self::IdentityPqAnchor,
        Self::ReaderCommitment,
        Self::RootCommitment,
        Self::EphemeralPublicKey,
        Self::DeviceBindingPop,
        Self::HedgedWrapCoins,
        Self::PairwiseEnvelope,
        Self::RecipientBundleEntry,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Principal => "principal",
            Self::IdentityPqAnchor => "identity_pq_anchor",
            Self::ReaderCommitment => "reader_commitment",
            Self::RootCommitment => "root_commitment",
            Self::EphemeralPublicKey => "ephemeral_public_key",
            Self::DeviceBindingPop => "device_binding_pop",
            Self::HedgedWrapCoins => "hedged_wrap_coins",
            Self::PairwiseEnvelope => "pairwise_envelope",
            Self::RecipientBundleEntry => "recipient_bundle_entry",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingContractDomain::MalformedSlot`].
    pub fn try_from_name(name: &str) -> PairingMalformedProductSlotAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingContractDomain::MalformedSlot,
            name,
        )
    }
}

impl TryFrom<&str> for PairingMalformedProductSlot {
    type Error = PairingContractValidationError;

    fn try_from(value: &str) -> PairingMalformedProductSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for PairingContractValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized pairing contract identifier \"{unrecognized_name}\" in domain {}",
                domain.name()
            ),
            Self::ZeroCasesPerCombination => {
                write!(
                    f,
                    "pairing contract cases_per_combination must be at least 1"
                )
            }
            Self::CasesPerCombinationExceedsMaximum {
                actual_cases,
                max_cases,
            } => write!(
                f,
                "pairing contract cases_per_combination {actual_cases} exceeds maximum {max_cases}"
            ),
            Self::RegressionCaseCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "pairing contract persisted_regressions count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ShrinkTraceExceedsMaximum {
                actual_steps,
                max_steps,
            } => write!(
                f,
                "pairing contract shrink_trace step count {actual_steps} exceeds maximum {max_steps}"
            ),
        }
    }
}

impl Error for PairingContractValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::ZeroCasesPerCombination
            | Self::CasesPerCombinationExceedsMaximum { .. }
            | Self::RegressionCaseCountExceedsMaximum { .. }
            | Self::ShrinkTraceExceedsMaximum { .. } => None,
        }
    }
}

impl Display for PairingStageProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidContractConfig(err) => {
                write!(f, "invalid pairing producer contract config: {err}")
            }
            Self::NoAdmittedPlanCombinations {
                release_compatibility_form,
            } => write!(
                f,
                "pairing producer contract found zero admitted plan combinations for release set {}",
                release_compatibility_form.name()
            ),
            Self::GeneratorFailure { detail } => {
                write!(f, "pairing producer contract generator failed: {detail}")
            }
            Self::AcceptanceRejectedAdmittedPlan {
                check,
                minimized_regression,
                refusal,
            } => write!(
                f,
                "pairing producer contract check {} rejected admitted plan (session={}, shrink_steps={}): {refusal}",
                check.name(),
                minimized_regression.plan_params.session_form().name(),
                minimized_regression.shrink_trace.len()
            ),
            Self::CallFailedOnAcceptedInput {
                check,
                minimized_regression,
                error,
            } => write!(
                f,
                "pairing producer contract check {} failed on accepted input (session={}, shrink_steps={}): {error}",
                check.name(),
                minimized_regression.plan_params.session_form().name(),
                minimized_regression.shrink_trace.len()
            ),
            Self::UnexpectedOutputSessionKind {
                check,
                minimized_regression,
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "pairing producer contract check {} observed output kind {} instead of expected {} (shrink_steps={})",
                check.name(),
                actual_kind.name(),
                expected_kind.name(),
                minimized_regression.shrink_trace.len()
            ),
            Self::OutputProductConformanceFailed {
                check,
                minimized_regression,
                detail,
            } => write!(
                f,
                "pairing producer contract check {} failed output product conformance (shrink_steps={}): {detail}",
                check.name(),
                minimized_regression.shrink_trace.len()
            ),
            Self::SingleUseDecapsulationKeyViolation {
                check,
                minimized_regression,
                reason,
            } => write!(
                f,
                "pairing producer contract check {} violated single-use dk_pair custody (shrink_steps={}): {reason}",
                check.name(),
                minimized_regression.shrink_trace.len()
            ),
            Self::SyncedBundleConfinementOrRoundTripMismatch {
                check,
                minimized_regression,
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "pairing producer contract check {} mismatched synced bundle slots (expected_count={}, actual_count={}, shrink_steps={})",
                check.name(),
                expected_slots.len(),
                actual_slots.len(),
                minimized_regression.shrink_trace.len()
            ),
        }
    }
}

impl Error for PairingStageProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidContractConfig(err) => Some(err),
            Self::AcceptanceRejectedAdmittedPlan { refusal, .. } => Some(refusal.as_ref()),
            Self::CallFailedOnAcceptedInput { error, .. } => Some(error),
            Self::SingleUseDecapsulationKeyViolation { reason, .. } => Some(reason),
            Self::NoAdmittedPlanCombinations { .. }
            | Self::GeneratorFailure { .. }
            | Self::UnexpectedOutputSessionKind { .. }
            | Self::OutputProductConformanceFailed { .. }
            | Self::SyncedBundleConfinementOrRoundTripMismatch { .. } => None,
        }
    }
}

impl Display for PairingStageConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidContractConfig(err) => {
                write!(f, "invalid pairing consumer contract config: {err}")
            }
            Self::NoAdmittedPlanCombinations {
                release_compatibility_form,
            } => write!(
                f,
                "pairing consumer contract found zero admitted plan combinations for release set {}",
                release_compatibility_form.name()
            ),
            Self::GeneratorFailure { detail } => {
                write!(f, "pairing consumer contract generator failed: {detail}")
            }
            Self::AcceptedInputRejected {
                check,
                minimized_regression,
                error,
            } => write!(
                f,
                "pairing consumer contract check {} falsely rejected accepted input (session={}, shrink_steps={}): {error}",
                check.name(),
                minimized_regression.plan_params.session_form().name(),
                minimized_regression.shrink_trace.len()
            ),
            Self::RejectedInputUnexpectedlyAccepted {
                check,
                minimized_regression,
                actual_output_kind,
            } => write!(
                f,
                "pairing consumer contract check {} unexpectedly accepted rejected input with output {} (shrink_steps={})",
                check.name(),
                actual_output_kind.name(),
                minimized_regression.shrink_trace.len()
            ),
            Self::UnexpectedRefusalDisposition {
                check,
                minimized_regression,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "pairing consumer contract check {} returned disposition {} instead of expected {} (shrink_steps={})",
                check.name(),
                actual_disposition.name(),
                expected_disposition.name(),
                minimized_regression.shrink_trace.len()
            ),
            Self::SingleUseInputNotRecoveredIntact {
                check,
                minimized_regression,
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "pairing consumer contract check {} failed single-use recovery (expected_kind={}, actual_kind={}, shrink_steps={})",
                check.name(),
                expected_kind.name(),
                actual_kind.name(),
                minimized_regression.shrink_trace.len()
            ),
        }
    }
}

impl Error for PairingStageConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidContractConfig(err) => Some(err),
            Self::AcceptedInputRejected { error, .. } => Some(error),
            Self::NoAdmittedPlanCombinations { .. }
            | Self::GeneratorFailure { .. }
            | Self::RejectedInputUnexpectedlyAccepted { .. }
            | Self::UnexpectedRefusalDisposition { .. }
            | Self::SingleUseInputNotRecoveredIntact { .. } => None,
        }
    }
}
