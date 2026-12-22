//! `test-support` closed contract-check, expected-refusal, and unaccepted-variant ordering/spelling implementations plus secret-free `Display` and `Error::source` for [`IdentityContractError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::IdentityOutputSlotForms;

use super::interface_contract::{
    IdentityConsumerExpectedRefusalKind, IdentityContractCheck, IdentityContractError,
    IdentityUnacceptedFormVariant,
};

impl IdentityContractCheck {
    /// Complete ordered array of every closed [`IdentityContractCheck`] variant in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::ProducerCaseAdmitted,
        Self::ProducerOutputReceiptDecoded,
        Self::ProducerDeclaredCoverageComplete,
        Self::ConsumerAcceptedSucceeded,
        Self::ConsumerUnacceptedFormRefused,
        Self::ConsumerBoundAdmitted,
        Self::ConsumerOutsideBoundRefused,
        Self::ConsumerMalformedEncodingValueRefusal,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this contract check milestone.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerCaseAdmitted => "producer_case_admitted",
            Self::ProducerOutputReceiptDecoded => "producer_output_receipt_decoded",
            Self::ProducerDeclaredCoverageComplete => "producer_declared_coverage_complete",
            Self::ConsumerAcceptedSucceeded => "consumer_accepted_succeeded",
            Self::ConsumerUnacceptedFormRefused => "consumer_unaccepted_form_refused",
            Self::ConsumerBoundAdmitted => "consumer_bound_admitted",
            Self::ConsumerOutsideBoundRefused => "consumer_outside_bound_refused",
            Self::ConsumerMalformedEncodingValueRefusal => {
                "consumer_malformed_encoding_value_refusal"
            }
        }
    }
}

impl IdentityConsumerExpectedRefusalKind {
    /// Complete ordered array of every closed [`IdentityConsumerExpectedRefusalKind`] variant in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::OutsideDeclaredBound, Self::MalformedEncoding];

    /// Returns the total canonical lowercase snake-case spelling for this expected refusal bucket.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutsideDeclaredBound => "outside_declared_bound",
            Self::MalformedEncoding => "malformed_encoding",
        }
    }
}

impl IdentityUnacceptedFormVariant {
    /// Returns the canonical lowercase snake-case spelling of the carried closed form descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublisherBinding(form) => form.name(),
            Self::Principal(form) => form.name(),
            Self::Handshake(form) => form.name(),
            Self::PqAnchor(form) => form.name(),
            Self::DidAnchor(form) => form.name(),
            Self::ReplayKeyingMode(mode) => mode.name(),
            Self::EnvelopePublicKey(form) => form.name(),
            Self::PopStatement(form) => form.name(),
            Self::Escrow(form) => form.name(),
            Self::UpstreamAttestation(presence) => presence.name(),
        }
    }
}

const fn output_slot_form_name(output_forms: &IdentityOutputSlotForms) -> &'static str {
    match output_forms {
        IdentityOutputSlotForms::PublisherBound { binding_form, .. } => binding_form.name(),
        IdentityOutputSlotForms::EscrowCommitted { escrow_form, .. } => escrow_form.name(),
        IdentityOutputSlotForms::DidConstructed {
            did_record_form, ..
        }
        | IdentityOutputSlotForms::DidVerified {
            did_record_form, ..
        } => did_record_form.name(),
    }
}

impl Display for IdentityContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyCaseList => {
                f.write_str("identity contract runner requires a non-empty case list")
            }
            Self::EmptyBoundCases => f.write_str(
                "identity consumer contract runner requires non-empty bound_admitted_cases and outside_bound_cases",
            ),
            Self::EmptyMalformedEncodingCases => f.write_str(
                "identity consumer contract runner requires non-empty malformed_encoding_cases",
            ),
            Self::ProducerCaseNotAdmitted {
                case_index,
                refusal,
            } => write!(
                f,
                "producer contract case {case_index} failed composition admission: {refusal}"
            ),
            Self::ProducerCallFailed { case_index, error } => write!(
                f,
                "producer contract case {case_index} failed inside call_identity: {error}"
            ),
            Self::ProducerOutputOperationMismatch {
                case_index,
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "producer contract case {case_index} returned output operation `{}` instead of expected `{}`",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::ProducerOutputReceiptDecodeFailed { case_index, error } => write!(
                f,
                "producer contract case {case_index} failed output receipt decoding: {error}"
            ),
            Self::MissingSupportedOperationCoverage { operation } => write!(
                f,
                "producer contract cases did not cover declared supported operation `{}`",
                operation.name()
            ),
            Self::MissingAcceptedChainCoverage { chain_forms } => write!(
                f,
                "producer contract cases did not cover declared accepted chain-forms profile `{}`",
                chain_forms.name()
            ),
            Self::MissingAcceptedPublisherBindingFormCoverage { binding_form } => write!(
                f,
                "producer contract cases did not cover declared publisher binding form `{}`",
                binding_form.name()
            ),
            Self::MissingAcceptedEscrowFormCoverage { escrow_form } => write!(
                f,
                "producer contract cases did not cover declared escrow form `{}`",
                escrow_form.name()
            ),
            Self::MissingAcceptedDidRecordFormCoverage {
                operation,
                did_record_form,
            } => write!(
                f,
                "producer contract cases did not cover declared DID anchor record form `{}` for operation `{}`",
                did_record_form.name(),
                operation.name()
            ),
            Self::UnacceptedCaseUnexpectedlyAdmitted {
                case_index,
                output_forms,
            } => write!(
                f,
                "unaccepted-form case {case_index} was unexpectedly admitted for operation `{}` with output form `{}`",
                output_forms.operation().name(),
                output_slot_form_name(output_forms)
            ),
            Self::UnacceptedCaseUnexpectedlySucceeded {
                case_index,
                output_operation,
            } => write!(
                f,
                "unaccepted-form case {case_index} unexpectedly succeeded with output operation `{}`",
                output_operation.name()
            ),
            Self::UnacceptedCaseWrongDisposition {
                case_index,
                actual_disposition,
            } => write!(
                f,
                "unaccepted-form case {case_index} returned disposition `{}` instead of `value_refusal`",
                actual_disposition.name()
            ),
            Self::UnacceptedCaseWrongRefusalDetail { case_index, error } => write!(
                f,
                "unaccepted-form case {case_index} returned unexpected refusal detail (expected receipt_form_refusal or slot_relation_refusal): {error}"
            ),
            Self::MissingUnacceptedOperationCoverage { operation } => write!(
                f,
                "unaccepted-form cases did not cover unaccepted operation `{}`",
                operation.name()
            ),
            Self::MissingUnacceptedChainCoverage { chain_forms } => write!(
                f,
                "unaccepted-form cases did not cover unaccepted chain-forms profile `{}`",
                chain_forms.name()
            ),
            Self::MissingUnacceptedPostureCoverage { posture } => write!(
                f,
                "unaccepted-form cases did not cover unaccepted authority posture `{}`",
                posture.name()
            ),
            Self::MissingUnacceptedFormCoverage { variant } => write!(
                f,
                "unaccepted-form cases did not cover unaccepted form descriptor `{}`",
                variant.name()
            ),
            Self::BoundOrMalformedCaseNotAdmitted {
                case_index,
                expected_refusal_kind,
                refusal,
            } => write!(
                f,
                "{} case {case_index} failed outer-form composition admission: {refusal}",
                expected_refusal_kind.name()
            ),
            Self::BoundOrMalformedCaseUnexpectedlySucceeded {
                case_index,
                expected_refusal_kind,
                output_operation,
            } => write!(
                f,
                "{} case {case_index} unexpectedly succeeded with output operation `{}`",
                expected_refusal_kind.name(),
                output_operation.name()
            ),
            Self::BoundOrMalformedCaseWrongDisposition {
                case_index,
                expected_refusal_kind,
                actual_disposition,
            } => write!(
                f,
                "{} case {case_index} returned disposition `{}` instead of `value_refusal`",
                expected_refusal_kind.name(),
                actual_disposition.name()
            ),
            Self::UnexpectedSingleUseInputRetained {
                case_index,
                retained_count,
            } => write!(
                f,
                "consumer contract case {case_index} unexpectedly retained {retained_count} unconsumed single-use input(s) on non-irreversible identity-port"
            ),
        }
    }
}

impl Error for IdentityContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerCaseNotAdmitted { refusal, .. }
            | Self::BoundOrMalformedCaseNotAdmitted { refusal, .. } => Some(refusal),
            Self::ProducerCallFailed { error, .. }
            | Self::UnacceptedCaseWrongRefusalDetail { error, .. } => Some(error.as_ref()),
            Self::ProducerOutputReceiptDecodeFailed { error, .. } => Some(error),
            Self::EmptyCaseList
            | Self::EmptyBoundCases
            | Self::EmptyMalformedEncodingCases
            | Self::ProducerOutputOperationMismatch { .. }
            | Self::MissingSupportedOperationCoverage { .. }
            | Self::MissingAcceptedChainCoverage { .. }
            | Self::MissingAcceptedPublisherBindingFormCoverage { .. }
            | Self::MissingAcceptedEscrowFormCoverage { .. }
            | Self::MissingAcceptedDidRecordFormCoverage { .. }
            | Self::UnacceptedCaseUnexpectedlyAdmitted { .. }
            | Self::UnacceptedCaseUnexpectedlySucceeded { .. }
            | Self::UnacceptedCaseWrongDisposition { .. }
            | Self::MissingUnacceptedOperationCoverage { .. }
            | Self::MissingUnacceptedChainCoverage { .. }
            | Self::MissingUnacceptedPostureCoverage { .. }
            | Self::MissingUnacceptedFormCoverage { .. }
            | Self::BoundOrMalformedCaseUnexpectedlySucceeded { .. }
            | Self::BoundOrMalformedCaseWrongDisposition { .. }
            | Self::UnexpectedSingleUseInputRetained { .. } => None,
        }
    }
}
