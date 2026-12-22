//! Closed-set projections for [`PaymentConsumerContractCheckKind`], metadata-only `Debug` implementations on contract params, and `Display`/`std::error::Error` implementations for [`PaymentContractViolation`] in [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface_contract::{
    PaymentConsumerContractCheckKind, PaymentConsumerContractParams, PaymentContractViolation,
    PaymentProducerContractParams,
};

impl PaymentConsumerContractCheckKind {
    /// Complete ordered slice of all seven closed [`PaymentConsumerContractCheckKind`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::UnacceptedInputForm,
        Self::SponsoredSubsidyRefusal,
        Self::UnboundOrMismatchedPaymentAsset,
        Self::ExpiryWindowOutOfBounds,
        Self::AmountOutOfBounds,
        Self::CallDeadlineOutOfBounds,
        Self::MalformedAcceptedInput,
    ];

    /// Total canonical lowercase snake-case spelling for this consumer-contract check kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnacceptedInputForm => "unaccepted_input_form",
            Self::SponsoredSubsidyRefusal => "sponsored_subsidy_refusal",
            Self::UnboundOrMismatchedPaymentAsset => "unbound_or_mismatched_payment_asset",
            Self::ExpiryWindowOutOfBounds => "expiry_window_out_of_bounds",
            Self::AmountOutOfBounds => "amount_out_of_bounds",
            Self::CallDeadlineOutOfBounds => "call_deadline_out_of_bounds",
            Self::MalformedAcceptedInput => "malformed_accepted_input",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`, with `0_u8` reserved) for this consumer-contract check kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnacceptedInputForm => 1,
            Self::SponsoredSubsidyRefusal => 2,
            Self::UnboundOrMismatchedPaymentAsset => 3,
            Self::ExpiryWindowOutOfBounds => 4,
            Self::AmountOutOfBounds => 5,
            Self::CallDeadlineOutOfBounds => 6,
            Self::MalformedAcceptedInput => 7,
        }
    }
}

impl Debug for PaymentProducerContractParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentProducerContractParams")
            .field("declaration", &self.declaration)
            .field("min_payment_amount", &self.min_payment_amount)
            .field("max_payment_amount", &self.max_payment_amount)
            .field("chain_ids_by_namespace", &self.chain_ids_by_namespace)
            .field("sample_seed", &self.sample_seed)
            .finish()
    }
}

impl Debug for PaymentConsumerContractParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentConsumerContractParams")
            .field("declaration", &self.declaration)
            .field("min_payment_amount", &self.min_payment_amount)
            .field("max_payment_amount", &self.max_payment_amount)
            .field("chain_ids_by_namespace", &self.chain_ids_by_namespace)
            .field("sample_seed", &self.sample_seed)
            .finish()
    }
}

impl Display for PaymentContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => {
                write!(f, "payment contract violation: declaration invalid ({err})")
            }
            Self::Composition(refusal) => {
                write!(
                    f,
                    "payment contract violation: composition refused ({refusal})"
                )
            }
            Self::MissingChainIdForNamespace { chain_namespace } => write!(
                f,
                "payment contract violation: missing or mismatched chain_id for namespace={}",
                chain_namespace.name()
            ),
            Self::UnexpectedFailure {
                operation_kind,
                input_form,
                disposition,
                refusal_detail_kind,
            } => write!(
                f,
                "payment contract violation: unexpected failure (operation={}, input_form={:?}, disposition={}, refusal_detail_kind={:?})",
                operation_kind.name(),
                input_form,
                disposition.name(),
                refusal_detail_kind.map(|kind| kind.name())
            ),
            Self::NonConformingOutput {
                expected_output_form,
                expected_lock_id: _,
                offending_slot,
            } => write!(
                f,
                "payment contract violation: non-conforming output (expected_output_form={:?}, offending_slot={})",
                expected_output_form,
                offending_slot.name()
            ),
            Self::UnexpectedAcceptance {
                check_kind,
                input_form,
            } => write!(
                f,
                "payment contract violation: unexpected acceptance (check={}, input_form={:?})",
                check_kind.name(),
                input_form
            ),
            Self::WrongRefusalDisposition {
                check_kind,
                actual_disposition,
            } => write!(
                f,
                "payment contract violation: wrong refusal disposition (check={}, actual_disposition={})",
                check_kind.name(),
                actual_disposition.name()
            ),
            Self::MissingUnconsumedInputRecovery {
                check_kind,
                input_form,
            } => write!(
                f,
                "payment contract violation: missing unconsumed input recovery (check={}, input_form={:?})",
                check_kind.name(),
                input_form
            ),
            Self::ResumeByKeyReturnedUnconsumedInputs { lock_id: _ } => write!(
                f,
                "payment contract violation: resume_by_key error unexpectedly returned unconsumed single-use inputs"
            ),
        }
    }
}

impl Error for PaymentContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::Composition(refusal) => Some(refusal),
            Self::MissingChainIdForNamespace { .. }
            | Self::UnexpectedFailure { .. }
            | Self::NonConformingOutput { .. }
            | Self::UnexpectedAcceptance { .. }
            | Self::WrongRefusalDisposition { .. }
            | Self::MissingUnconsumedInputRecovery { .. }
            | Self::ResumeByKeyReturnedUnconsumedInputs { .. } => None,
        }
    }
}
