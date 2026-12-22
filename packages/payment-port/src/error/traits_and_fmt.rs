//! Outer equality, form-descriptor-only `Debug`, secret-free `XA-04` `Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::UnconsumedPaymentInputs;

use super::interface::{
    PaymentError, PaymentErrorCause, PaymentErrorConstructionError,
    PaymentErrorConstructionFailureKind, PaymentErrorIdentifierError, PaymentErrorRecoverySplit,
    PaymentMemberErrorParams, PaymentRefusalDetail, PaymentRefusalErrorParams,
};

struct DisplayAsDebug<'a, T: Display + ?Sized>(&'a T);

impl<T: Display + ?Sized> Debug for DisplayAsDebug<'_, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self.0, f)
    }
}

impl PartialEq for PaymentError {
    fn eq(&self, other: &Self) -> bool {
        let cause_eq = match (&self.state.cause, &other.state.cause) {
            (PaymentErrorCause::MemberSource(_), PaymentErrorCause::MemberSource(_)) => true,
            (PaymentErrorCause::RefusalDetail(lhs), PaymentErrorCause::RefusalDetail(rhs)) => {
                lhs == rhs
            }
            (PaymentErrorCause::MemberSource(_), PaymentErrorCause::RefusalDetail(_))
            | (PaymentErrorCause::RefusalDetail(_), PaymentErrorCause::MemberSource(_)) => false,
        };
        self.state.disposition == other.state.disposition
            && self.state.member_id == other.state.member_id
            && self.state.operation_kind == other.state.operation_kind
            && self.state.lock_id == other.state.lock_id
            && cause_eq
            && self.unconsumed_input_form() == other.unconsumed_input_form()
    }
}

impl Eq for PaymentError {}

impl PartialEq for PaymentErrorRecoverySplit {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && self
                .unconsumed_inputs
                .as_ref()
                .map(UnconsumedPaymentInputs::signed_intent_form)
                == other
                    .unconsumed_inputs
                    .as_ref()
                    .map(UnconsumedPaymentInputs::signed_intent_form)
    }
}

impl Eq for PaymentErrorRecoverySplit {}

impl PartialEq for PaymentErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.unconsumed_input_form() == other.unconsumed_input_form()
    }
}

impl Eq for PaymentErrorConstructionError {}

impl Debug for PaymentErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentErrorConstructionError")
            .field("kind", &self.kind)
            .field("unconsumed_input_form", &self.unconsumed_input_form())
            .finish()
    }
}

impl Display for PaymentErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            PaymentErrorConstructionFailureKind::DisallowedUnconsumedInputs { disposition } => {
                write!(
                    f,
                    "payment-port error construction refused: unconsumed inputs disallowed on disposition={}",
                    disposition.name()
                )?;
            }
            PaymentErrorConstructionFailureKind::IncompatibleDispositionForDetail {
                disposition,
                detail_kind,
            } => {
                write!(
                    f,
                    "payment-port error construction refused: disposition={} incompatible with detail_kind={}",
                    disposition.name(),
                    detail_kind.name()
                )?;
            }
        }
        if let Some(form) = self.unconsumed_input_form() {
            write!(f, " (preserved_unconsumed_input_form={})", form.name())?;
        }
        Ok(())
    }
}

impl Error for PaymentErrorConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for PaymentErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized payment-port error {} spelling: {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid payment-port error {} wire code: {wire_code}",
                domain.name()
            ),
        }
    }
}

impl Error for PaymentErrorIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for PaymentRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => write!(
                f,
                "receipt_form_refusal(expected_slot={})",
                expected_slot.name()
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "replayed_failure(record_version={}, fact_kind={})",
                outcome.record_version().name(),
                outcome.observation().fact_kind().name()
            ),
            Self::LiveLeaseConflict => write!(f, "live_lease_conflict"),
            Self::KeyPayloadMismatch => write!(f, "key_payload_mismatch"),
            Self::AlreadyClaimedSingleUseOutput => write!(f, "already_claimed_single_use_output"),
            Self::Declaration(err) => write!(f, "declaration({err})"),
        }
    }
}

impl Debug for PaymentRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}

impl Debug for PaymentMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("PaymentMemberErrorParams");
        let _ = builder
            .field("disposition", &self.disposition)
            .field("member_id", &self.member_id)
            .field("operation_kind", &self.operation_kind)
            .field("has_lock_id", &self.lock_id.is_some())
            .field("source", &DisplayAsDebug(self.source.as_ref()))
            .field(
                "unconsumed_input_form",
                &self
                    .unconsumed_inputs
                    .as_ref()
                    .map(UnconsumedPaymentInputs::signed_intent_form),
            );
        builder.finish()
    }
}

impl Debug for PaymentRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("PaymentRefusalErrorParams");
        let _ = builder
            .field("disposition", &self.disposition)
            .field("member_id", &self.member_id)
            .field("operation_kind", &self.operation_kind)
            .field("has_lock_id", &self.lock_id.is_some())
            .field("detail", &self.detail)
            .field(
                "unconsumed_input_form",
                &self
                    .unconsumed_inputs
                    .as_ref()
                    .map(UnconsumedPaymentInputs::signed_intent_form),
            );
        builder.finish()
    }
}

impl Debug for PaymentErrorRecoverySplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaymentErrorRecoverySplit")
            .field("error", &self.error)
            .field(
                "unconsumed_input_form",
                &self
                    .unconsumed_inputs
                    .as_ref()
                    .map(UnconsumedPaymentInputs::signed_intent_form),
            )
            .finish()
    }
}

impl Debug for PaymentError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("PaymentError");
        let _ = builder
            .field("disposition", &self.state.disposition)
            .field("member_id", &self.state.member_id)
            .field("operation_kind", &self.state.operation_kind)
            .field("has_lock_id", &self.state.lock_id.is_some());
        match &self.state.cause {
            PaymentErrorCause::MemberSource(source) => {
                let _ = builder.field("member_source", &DisplayAsDebug(source.as_ref()));
            }
            PaymentErrorCause::RefusalDetail(detail) => {
                let _ = builder.field("refusal_detail", detail);
            }
        }
        let _ = builder
            .field("unconsumed_input_form", &self.unconsumed_input_form())
            .field("recovery_action", &self.recovery_action());
        builder.finish()
    }
}

impl Display for PaymentError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "payment-port error (disposition={}",
            self.state.disposition.name()
        )?;
        if let Some(member_id) = self.state.member_id {
            write!(f, ", member={}", member_id.name())?;
        }
        if let Some(operation_kind) = self.state.operation_kind {
            write!(f, ", operation={}", operation_kind.name())?;
        }
        match &self.state.cause {
            PaymentErrorCause::MemberSource(source) => {
                write!(f, ", member_source={source}")?;
            }
            PaymentErrorCause::RefusalDetail(detail) => {
                write!(f, ", refusal={detail}")?;
            }
        }
        if let Some(form) = self.unconsumed_input_form() {
            write!(f, ", unconsumed_input_form={}", form.name())?;
        }
        write!(f, ", recovery_action={})", self.recovery_action().name())
    }
}

impl Error for PaymentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.state.cause {
            PaymentErrorCause::MemberSource(source) => Some(source.as_ref()),
            PaymentErrorCause::RefusalDetail(PaymentRefusalDetail::Declaration(inner)) => {
                Some(inner)
            }
            PaymentErrorCause::RefusalDetail(
                PaymentRefusalDetail::ReceiptFormRefusal { .. }
                | PaymentRefusalDetail::UnselectedIdentifier { .. }
                | PaymentRefusalDetail::ReplayedFailure { .. }
                | PaymentRefusalDetail::LiveLeaseConflict
                | PaymentRefusalDetail::KeyPayloadMismatch
                | PaymentRefusalDetail::AlreadyClaimedSingleUseOutput,
            ) => None,
        }
    }
}
