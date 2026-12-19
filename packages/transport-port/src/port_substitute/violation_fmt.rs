//! Secret-free `std::fmt::Display` and cause-preserving `std::error::Error` implementations for [`TransportPortContractViolation`].

use std::fmt::{Display, Formatter};

use super::interface_violation::TransportPortContractViolation;

impl Display for TransportPortContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized transport port-substitute {} identifier spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized transport port-substitute {} wire code {}",
                domain.name(),
                wire_code
            ),
            Self::DeclarationIdentifierMismatch {
                expected_identifier,
                declared_identifier,
            } => write!(
                f,
                "transport port contract expected member {} but declaration reported {}",
                expected_identifier.name(),
                declared_identifier.name()
            ),
            Self::ZeroSamplesPerFormConfigured { identifier } => write!(
                f,
                "transport port contract configured 0 samples_per_form for member {}",
                identifier.name()
            ),
            Self::SubjectMemberMissingFromCallDeps { identifier } => write!(
                f,
                "transport port contract subject member {} is absent from call_deps",
                identifier.name()
            ),
            Self::NarrowedHolderScopeDoesNotRestrictDeclaration { identifier } => write!(
                f,
                "transport port contract narrowed_holder_scope excludes zero stage configurations admitted by member {}",
                identifier.name()
            ),
            Self::NoNetworkFormAdmittedForPortVerification { identifier } => write!(
                f,
                "transport port contract admits zero network transfer forms for member {}",
                identifier.name()
            ),
            Self::ProducerOrConsumerContract(inner) => write!(
                f,
                "transport port contract failed during producer_and_consumer_contracts: {inner}"
            ),
            Self::AcceptanceRejectedAdmittedPortForm {
                phase,
                stage_plan_params,
                refusal,
            } => write!(
                f,
                "transport port contract phase {} rejected admitted {} stage form: {refusal}",
                phase.name(),
                stage_plan_params.operation_kind().name()
            ),
            Self::PortOperationFailed {
                phase,
                stage_plan_params,
                error,
            } => write!(
                f,
                "transport port contract phase {} failed during {}: {error}",
                phase.name(),
                stage_plan_params.operation_kind().name()
            ),
            Self::PortOutputValidationFailed { phase, error } => write!(
                f,
                "transport port contract phase {} output validation failed: {error}",
                phase.name()
            ),
            Self::NonDeterministicRootToLocatorTranslation {
                identifier,
                initial_locator,
                repeated_locator,
            } => write!(
                f,
                "transport member {} emitted non-deterministic root-to-locator translation across {:?} and {:?}",
                identifier.name(),
                initial_locator.form(),
                repeated_locator.form()
            ),
            Self::MultiHomedObjectDivergence {
                identifier,
                expected_root,
                actual_root,
            } => write!(
                f,
                "transport member {} diverged across multi-homed compatible locators (expected scheme {}, actual scheme {})",
                identifier.name(),
                expected_root.scheme_id().name(),
                actual_root.scheme_id().name()
            ),
            Self::IncrementalStagingProgressInconsistent {
                identifier,
                expected_staged_count,
                actual_staged_count,
                complete_object_staged,
            } => write!(
                f,
                "transport member {} reported inconsistent incremental seed-staging progress (expected {} pieces, got {}, complete_object_staged={})",
                identifier.name(),
                expected_staged_count,
                actual_staged_count,
                complete_object_staged
            ),
            Self::IncrementalAcquisitionRemainingCountInvalid {
                identifier,
                expected_remaining,
                actual_remaining,
            } => write!(
                f,
                "transport member {} reported invalid incremental acquisition remaining count (expected {}, got {})",
                identifier.name(),
                expected_remaining,
                actual_remaining
            ),
            Self::ExpectedPortRefusalAccepted {
                phase,
                stage_plan_params,
                output_form,
            } => write!(
                f,
                "transport port contract phase {} unexpectedly accepted invalid {} request and emitted {}",
                phase.name(),
                stage_plan_params.operation_kind().name(),
                output_form.operation_kind().name()
            ),
            Self::UnexpectedPortRefusalShape {
                phase,
                expected_disposition,
                actual_disposition,
                error,
            } => write!(
                f,
                "transport port contract phase {} expected {} refusal shape but observed {}: {error}",
                phase.name(),
                expected_disposition.name(),
                actual_disposition.name()
            ),
            Self::InterruptedWindowProgressInvalid {
                identifier,
                progress,
            } => write!(
                f,
                "transport member {} reported invalid interrupted window progress (verified {} of {}, remaining {})",
                identifier.name(),
                progress.verified_piece_count(),
                progress.total_piece_count(),
                progress.remaining_piece_count()
            ),
            Self::CheckedCounterOverflow { phase } => write!(
                f,
                "checked counter overflowed during transport port contract phase {}",
                phase.name()
            ),
        }
    }
}

impl std::error::Error for TransportPortContractViolation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ProducerOrConsumerContract(inner) => Some(inner.as_ref()),
            Self::AcceptanceRejectedAdmittedPortForm { refusal, .. } => Some(refusal.as_ref()),
            Self::PortOperationFailed { error, .. }
            | Self::UnexpectedPortRefusalShape { error, .. } => Some(error.as_ref()),
            Self::PortOutputValidationFailed { error, .. } => Some(error.as_ref()),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DeclarationIdentifierMismatch { .. }
            | Self::ZeroSamplesPerFormConfigured { .. }
            | Self::SubjectMemberMissingFromCallDeps { .. }
            | Self::NarrowedHolderScopeDoesNotRestrictDeclaration { .. }
            | Self::NoNetworkFormAdmittedForPortVerification { .. }
            | Self::NonDeterministicRootToLocatorTranslation { .. }
            | Self::MultiHomedObjectDivergence { .. }
            | Self::IncrementalStagingProgressInconsistent { .. }
            | Self::IncrementalAcquisitionRemainingCountInvalid { .. }
            | Self::ExpectedPortRefusalAccepted { .. }
            | Self::InterruptedWindowProgressInvalid { .. }
            | Self::CheckedCounterOverflow { .. } => None,
        }
    }
}
