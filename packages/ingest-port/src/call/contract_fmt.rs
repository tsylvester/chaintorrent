//! Canonical `ALL` / `name` implementations for contract check identifiers and secret-free `Display` / `std::error::Error` implementations for [`IngestProducerContractError`] and [`IngestConsumerContractError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::{
    IngestConsumerContractCheck, IngestConsumerContractError, IngestProducerContractCheck,
    IngestProducerContractError,
};

impl IngestProducerContractCheck {
    /// Complete closed set of producer-contract checks in strictly ascending declaration order.
    pub const ALL: [Self; 4] = [
        Self::PreRunCompositionAdmission,
        Self::MemberInvocationSuccess,
        Self::EmittedFormAlignment,
        Self::OutputReceiptConformance,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this producer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreRunCompositionAdmission => "pre_run_composition_admission",
            Self::MemberInvocationSuccess => "member_invocation_success",
            Self::EmittedFormAlignment => "emitted_form_alignment",
            Self::OutputReceiptConformance => "output_receipt_conformance",
        }
    }
}

impl IngestConsumerContractCheck {
    /// Complete closed set of consumer-contract checks in strictly ascending declaration order.
    pub const ALL: [Self; 5] = [
        Self::RegressionFixtureReplay,
        Self::AcceptedFormsAndDeclaredBounds,
        Self::UnacceptedDescriptorVariant,
        Self::OutsideDeclaredBound,
        Self::MalformedEncodingValueDisposition,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this consumer-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegressionFixtureReplay => "regression_fixture_replay",
            Self::AcceptedFormsAndDeclaredBounds => "accepted_forms_and_declared_bounds",
            Self::UnacceptedDescriptorVariant => "unaccepted_descriptor_variant",
            Self::OutsideDeclaredBound => "outside_declared_bound",
            Self::MalformedEncodingValueDisposition => "malformed_encoding_value_disposition",
        }
    }
}

impl Display for IngestProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCorpusCoverage {
                missing_operation,
                missing_policy,
            } => write!(
                f,
                "ingest producer contract corpus missing coverage for operation {} under policy {}",
                missing_operation.name(),
                missing_policy.name()
            ),
            Self::DeclarationComposition(refusal) => write!(
                f,
                "ingest producer contract declaration failed pre-run composition admission: {refusal}"
            ),
            Self::CorpusEncoding(error) => write!(
                f,
                "ingest producer contract corpus failed canonical product encoding: {error}"
            ),
            Self::MemberReturnedFailure {
                check,
                operation_kind,
                error,
            } => write!(
                f,
                "ingest producer contract check {} failed for operation {}: {error}",
                check.name(),
                operation_kind.name()
            ),
            Self::EmittedFormMismatch {
                expected_form,
                actual_form,
                validation_error,
            } => write!(
                f,
                "ingest producer contract emitted output form mismatch (expected slot {}, actual slot {}): {validation_error}",
                expected_form.output_slot().name(),
                actual_form.output_slot().name()
            ),
            Self::OutputDecodeFailed {
                expected_form,
                error,
            } => write!(
                f,
                "ingest producer contract output decode_receipt failed for slot {}: {error}",
                expected_form.output_slot().name()
            ),
            Self::OutputRelationViolated {
                operation_kind,
                expected_output_slot,
            } => write!(
                f,
                "ingest producer contract provenance relation violated for operation {} on output slot {}",
                operation_kind.name(),
                expected_output_slot.name()
            ),
        }
    }
}

impl Error for IngestProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeclarationComposition(err) => Some(err),
            Self::CorpusEncoding(err) => Some(err),
            Self::MemberReturnedFailure { error, .. } => Some(error.as_ref()),
            Self::EmittedFormMismatch {
                validation_error, ..
            } => Some(validation_error),
            Self::OutputDecodeFailed { error, .. } => Some(error),
            Self::EmptyCorpusCoverage { .. } | Self::OutputRelationViolated { .. } => None,
        }
    }
}

impl Display for IngestConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCorpusCoverage {
                missing_operation,
                missing_policy,
            } => write!(
                f,
                "ingest consumer contract corpus missing coverage for operation {} under policy {}",
                missing_operation.name(),
                missing_policy.name()
            ),
            Self::CorpusEncoding(error) => write!(
                f,
                "ingest consumer contract corpus failed canonical product encoding: {error}"
            ),
            Self::AcceptedCaseRejected {
                check,
                operation_kind,
                error,
            } => write!(
                f,
                "ingest consumer contract check {} rejected valid case for operation {}: {error}",
                check.name(),
                operation_kind.name()
            ),
            Self::UnacceptedDescriptorAdmitted {
                operation_kind,
                presented_form,
            } => write!(
                f,
                "ingest consumer contract member admitted unaccepted descriptor on slot {} for operation {}",
                presented_form.input_slot().name(),
                operation_kind.name()
            ),
            Self::DisallowedScopeAdmitted { scope_kind } => write!(
                f,
                "ingest consumer contract member admitted disallowed idempotency scope {}",
                scope_kind.name()
            ),
            Self::OutOfBoundsPlanAdmitted { operation_kind } => write!(
                f,
                "ingest consumer contract member admitted out-of-bounds plan for operation {}",
                operation_kind.name()
            ),
            Self::MalformedInputAdmitted {
                check,
                operation_kind,
                accepted_form,
            } => write!(
                f,
                "ingest consumer contract check {} admitted malformed encoding on slot {} for operation {}",
                check.name(),
                accepted_form.input_slot().name(),
                operation_kind.name()
            ),
            Self::WrongMalformedDisposition {
                check,
                operation_kind,
                actual_disposition,
                error,
            } => write!(
                f,
                "ingest consumer contract check {} received non-value_refusal disposition {} for operation {}: {error}",
                check.name(),
                actual_disposition.name(),
                operation_kind.name()
            ),
        }
    }
}

impl Error for IngestConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CorpusEncoding(err) => Some(err),
            Self::AcceptedCaseRejected { error, .. }
            | Self::WrongMalformedDisposition { error, .. } => Some(error.as_ref()),
            Self::EmptyCorpusCoverage { .. }
            | Self::UnacceptedDescriptorAdmitted { .. }
            | Self::DisallowedScopeAdmitted { .. }
            | Self::OutOfBoundsPlanAdmitted { .. }
            | Self::MalformedInputAdmitted { .. } => None,
        }
    }
}
