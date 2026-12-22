//! Closed section ordering/spellings, keys-only contract-deps `Debug`, and secret-free contract error `Display` and `Error::source` for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface_contract::{
    ClaimVerifierConsumerContractDeps, ClaimVerifierConsumerContractError,
    ClaimVerifierConsumerContractSection, ClaimVerifierProducerContractDeps,
    ClaimVerifierProducerContractError,
};

impl ClaimVerifierConsumerContractSection {
    /// Complete closed consumer-contract section set in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [Self::Accepted, Self::RefusedForm, Self::ValueRefusal];

    /// Total canonical lowercase snake-case spelling for this consumer-contract section.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::RefusedForm => "refused_form",
            Self::ValueRefusal => "value_refusal",
        }
    }
}

impl Debug for ClaimVerifierProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimVerifierProducerContractDeps")
            .field("call_deps", &self.call_deps)
            .finish()
    }
}

impl Debug for ClaimVerifierConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimVerifierConsumerContractDeps")
            .field("call_deps", &self.call_deps)
            .finish()
    }
}

impl Display for ClaimVerifierProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyCases => f.write_str("producer contract requires at least one case"),
            Self::PlanMemberMismatch {
                case_index,
                expected_member,
                actual_member,
            } => write!(
                f,
                "producer contract case {case_index} plan member mismatch: expected={} actual={}",
                expected_member.name(),
                actual_member.name()
            ),
            Self::AcceptanceRefused {
                case_index,
                refusal,
            } => write!(
                f,
                "producer contract case {case_index} refused by acceptance: {refusal}"
            ),
            Self::ClaimVerifier { case_index, error } => write!(
                f,
                "producer contract case {case_index} call failed: member={} operation={} disposition={} recovery_action={}",
                error.member_id().name(),
                error.operation_kind().name(),
                error.disposition().name(),
                error.recovery_action().name()
            ),
            Self::OutputFormMismatch {
                case_index,
                expected_form,
                actual_form,
            } => write!(
                f,
                "producer contract case {case_index} output form mismatch: expected={expected_form:?} actual={actual_form:?}"
            ),
            Self::VoucherDecodeFailed {
                case_index,
                operation_kind,
                reason,
            } => write!(
                f,
                "producer contract case {case_index} voucher decode failed for {}: {reason}",
                operation_kind.name()
            ),
            Self::ProofMaterialCommitReceiptMismatch {
                case_index,
                expected_form,
                actual_form,
            } => write!(
                f,
                "producer contract case {case_index} proof material commit receipt mismatch: expected={expected_form} actual={actual_form}"
            ),
            Self::VoucherMetadataMismatch {
                case_index,
                operation_kind,
            } => write!(
                f,
                "producer contract case {case_index} decoded voucher metadata mismatch for {}",
                operation_kind.name()
            ),
            Self::QueriedKeysFilterMismatch { case_index } => write!(
                f,
                "producer contract case {case_index} queried verifier key record disagreed with filter_verifier_key_id"
            ),
        }
    }
}

impl Error for ClaimVerifierProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AcceptanceRefused { refusal, .. } => Some(refusal),
            Self::ClaimVerifier { error, .. } => Some(error),
            Self::VoucherDecodeFailed { reason, .. } => Some(reason),
            Self::EmptyCases
            | Self::PlanMemberMismatch { .. }
            | Self::OutputFormMismatch { .. }
            | Self::ProofMaterialCommitReceiptMismatch { .. }
            | Self::VoucherMetadataMismatch { .. }
            | Self::QueriedKeysFilterMismatch { .. } => None,
        }
    }
}

impl Display for ClaimVerifierConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptySection { section } => write!(
                f,
                "consumer contract section {} requires at least one case",
                section.name()
            ),
            Self::PlanMemberMismatch {
                section,
                case_index,
                expected_member,
                actual_member,
            } => write!(
                f,
                "consumer contract section {} case {case_index} plan member mismatch: expected={} actual={}",
                section.name(),
                expected_member.name(),
                actual_member.name()
            ),
            Self::ProducerContractFailure(err) => {
                write!(f, "consumer contract accepted section failed: {err}")
            }
            Self::RefusedFormUnexpectedlyAdmitted {
                case_index,
                computed_output_form,
            } => write!(
                f,
                "consumer contract refused_form case {case_index} unexpectedly admitted with output_form={computed_output_form:?}"
            ),
            Self::RefusedFormRuntimePayloadFormMismatch {
                case_index,
                expected_input_form,
                actual_input_form,
            } => write!(
                f,
                "consumer contract refused_form case {case_index} runtime payload input form mismatch: expected={expected_input_form:?} actual={actual_input_form:?}"
            ),
            Self::RefusedFormUnexpectedSuccess {
                case_index,
                output_form,
            } => write!(
                f,
                "consumer contract refused_form case {case_index} unexpectedly succeeded with output_form={output_form:?}"
            ),
            Self::ValueRefusalAcceptanceRefused {
                case_index,
                refusal,
            } => write!(
                f,
                "consumer contract value_refusal case {case_index} refused by acceptance: {refusal}"
            ),
            Self::ValueRefusalUnexpectedSuccess {
                case_index,
                output_form,
            } => write!(
                f,
                "consumer contract value_refusal case {case_index} unexpectedly succeeded with output_form={output_form:?}"
            ),
            Self::UnexpectedErrorDisposition {
                section,
                case_index,
                expected_disposition,
                error,
            } => write!(
                f,
                "consumer contract section {} case {case_index} returned unexpected disposition: expected={} actual={} member={} operation={} recovery_action={}",
                section.name(),
                expected_disposition.name(),
                error.disposition().name(),
                error.member_id().name(),
                error.operation_kind().name(),
                error.recovery_action().name()
            ),
            Self::UnconsumedInputNotRecovered {
                section,
                case_index,
                operation_kind,
            } => write!(
                f,
                "consumer contract section {} case {case_index} failed to recover unconsumed single-use input for {}",
                section.name(),
                operation_kind.name()
            ),
        }
    }
}

impl Error for ClaimVerifierConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerContractFailure(err) => Some(err),
            Self::ValueRefusalAcceptanceRefused { refusal, .. } => Some(refusal),
            Self::UnexpectedErrorDisposition { error, .. } => Some(error),
            Self::EmptySection { .. }
            | Self::PlanMemberMismatch { .. }
            | Self::RefusedFormUnexpectedlyAdmitted { .. }
            | Self::RefusedFormRuntimePayloadFormMismatch { .. }
            | Self::RefusedFormUnexpectedSuccess { .. }
            | Self::ValueRefusalUnexpectedSuccess { .. }
            | Self::UnconsumedInputNotRecovered { .. } => None,
        }
    }
}
