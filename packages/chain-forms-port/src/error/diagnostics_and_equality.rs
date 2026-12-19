//! Secret-free `Debug`, `Display`, and `std::error::Error` chains across [`super`] types, plus `test-support` constant-time single-use equality and outer error equality.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    ChainFormsError, ChainFormsErrorCause, ChainFormsErrorIdentifierError, ChainFormsMemberContext,
    ChainFormsRefusalDetail, ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{
    ChainFormsErrorParams, ChainFormsErrorParts, ChainFormsFailureClassification,
    ChainFormsPreEffectCause, SampleChainFormsMemberError,
};

impl Debug for ChainFormsSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BoundaryWrapper(wrapper) => f
                .debug_struct("ChainFormsSingleUseInput")
                .field("kind", &self.kind().name())
                .field("input", wrapper)
                .finish(),
            Self::SignedIntent(product) => f
                .debug_struct("ChainFormsSingleUseInput")
                .field("kind", &self.kind().name())
                .field("input", product)
                .finish(),
            Self::ClaimVoucher(product) => f
                .debug_struct("ChainFormsSingleUseInput")
                .field("kind", &self.kind().name())
                .field("input", product)
                .finish(),
        }
    }
}

impl Display for ChainFormsSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BoundaryWrapper(wrapper) => write!(f, "{}({wrapper})", self.kind().name()),
            Self::SignedIntent(product) => write!(f, "{}({product})", self.kind().name()),
            Self::ClaimVoucher(product) => write!(f, "{}({product})", self.kind().name()),
        }
    }
}

impl Display for ChainFormsErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling: {unrecognized_name:?}",
                domain.name()
            ),
            Self::InvalidWireCode { domain, wire_code } => {
                write!(f, "invalid {} wire code: {wire_code}", domain.name())
            }
        }
    }
}

impl Error for ChainFormsErrorIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnrecognizedIdentifierName { .. } | Self::InvalidWireCode { .. } => None,
        }
    }
}

impl Display for ChainFormsRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => write!(
                f,
                "receipt form descriptor refused for slot {}",
                expected_slot.name()
            ),
            Self::UnselectedIdentifier { identifier } => write!(
                f,
                "chain-forms member {} is not selected",
                identifier.name()
            ),
            Self::ReplayedFailure { outcome } => write!(
                f,
                "replayed settled failure envelope (version={}, fencing_token={}, settled_at_unix_millis={})",
                outcome.record_version().name(),
                outcome.fencing_token().sequence(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict => f.write_str("live idempotency lease conflict"),
            Self::KeyPayloadMismatch => f.write_str("idempotency key payload fingerprint mismatch"),
            Self::AlreadyClaimedSingleUseOutput => {
                f.write_str("single-use settled output already claimed")
            }
        }
    }
}

impl Debug for ChainFormsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainFormsError")
            .field("disposition", &self.inner.disposition)
            .field("context", &self.inner.context)
            .field("cause", &self.inner.cause)
            .field("unconsumed_inputs", &self.inner.unconsumed_inputs)
            .finish()
    }
}

impl Display for ChainFormsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_label = match self.inner.context.member {
            ChainFormsMemberContext::Unbound => "unbound",
            ChainFormsMemberContext::Selected(identifier) => identifier.name(),
        };
        let stage_key_label = match &self.inner.context.stage_key {
            ChainFormsStageKeyContext::Absent => "absent",
            ChainFormsStageKeyContext::Bound(_) => "bound",
        };
        write!(
            f,
            "chain-forms error (disposition={}, member={member_label}, operation={}, stage_key={stage_key_label}): ",
            self.inner.disposition.name(),
            self.inner.context.operation.name()
        )?;
        match &self.inner.cause {
            ChainFormsErrorCause::MemberSource(source) => write!(f, "{source}")?,
            ChainFormsErrorCause::RefusalDetail(detail) => write!(f, "{detail}")?,
        }
        if !self.inner.unconsumed_inputs.is_empty() {
            f.write_str(" [unconsumed_inputs: ")?;
            for (index, input) in self.inner.unconsumed_inputs.iter().enumerate() {
                if index > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{input}")?;
            }
            f.write_str("]")?;
        }
        Ok(())
    }
}

impl Error for ChainFormsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            ChainFormsErrorCause::MemberSource(source) => Some(&**source),
            ChainFormsErrorCause::RefusalDetail(_) => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Display for SampleChainFormsMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample chain-forms member error (code={}): {}",
            self.code, self.detail
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Error for SampleChainFormsMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for ChainFormsSingleUseInput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        match (self, other) {
            (Self::BoundaryWrapper(left), Self::BoundaryWrapper(right)) => left.ct_eq(right),
            (Self::SignedIntent(left), Self::SignedIntent(right)) => left.ct_eq(right),
            (Self::ClaimVoucher(left), Self::ClaimVoucher(right)) => left.ct_eq(right),
            (Self::BoundaryWrapper(_), Self::SignedIntent(_) | Self::ClaimVoucher(_))
            | (Self::SignedIntent(_), Self::BoundaryWrapper(_) | Self::ClaimVoucher(_))
            | (Self::ClaimVoucher(_), Self::BoundaryWrapper(_) | Self::SignedIntent(_)) => {
                subtle::Choice::from(0_u8)
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainFormsSingleUseInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainFormsSingleUseInput {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainFormsErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainFormsErrorCause {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainFormsPreEffectCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_))
            | (Self::LiveLeaseConflict, Self::LiveLeaseConflict)
            | (Self::KeyPayloadMismatch, Self::KeyPayloadMismatch) => true,
            (
                Self::ReceiptFormRefusal {
                    expected_slot: left,
                },
                Self::ReceiptFormRefusal {
                    expected_slot: right,
                },
            ) => left == right,
            (
                Self::UnselectedIdentifier { identifier: left },
                Self::UnselectedIdentifier { identifier: right },
            ) => left == right,
            (
                Self::MemberSource(_),
                Self::ReceiptFormRefusal { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::LiveLeaseConflict
                | Self::KeyPayloadMismatch,
            )
            | (
                Self::ReceiptFormRefusal { .. },
                Self::MemberSource(_)
                | Self::UnselectedIdentifier { .. }
                | Self::LiveLeaseConflict
                | Self::KeyPayloadMismatch,
            )
            | (
                Self::UnselectedIdentifier { .. },
                Self::MemberSource(_)
                | Self::ReceiptFormRefusal { .. }
                | Self::LiveLeaseConflict
                | Self::KeyPayloadMismatch,
            )
            | (
                Self::LiveLeaseConflict,
                Self::MemberSource(_)
                | Self::ReceiptFormRefusal { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::KeyPayloadMismatch,
            )
            | (
                Self::KeyPayloadMismatch,
                Self::MemberSource(_)
                | Self::ReceiptFormRefusal { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::LiveLeaseConflict,
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainFormsPreEffectCause {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainFormsFailureClassification {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::WithoutInputRecovery {
                    disposition: left_disposition,
                    cause: left_cause,
                },
                Self::WithoutInputRecovery {
                    disposition: right_disposition,
                    cause: right_cause,
                },
            ) => left_disposition == right_disposition && left_cause == right_cause,
            (
                Self::PreEffectRecovered {
                    disposition: left_disposition,
                    cause: left_cause,
                    unconsumed_inputs: left_inputs,
                },
                Self::PreEffectRecovered {
                    disposition: right_disposition,
                    cause: right_cause,
                    unconsumed_inputs: right_inputs,
                },
            ) => {
                left_disposition == right_disposition
                    && left_cause == right_cause
                    && left_inputs == right_inputs
            }
            (Self::WithoutInputRecovery { .. }, Self::PreEffectRecovered { .. })
            | (Self::PreEffectRecovered { .. }, Self::WithoutInputRecovery { .. }) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainFormsFailureClassification {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainFormsErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context && self.classification == other.classification
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainFormsErrorParams {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainFormsErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.context == other.context
            && self.cause == other.cause
            && self.unconsumed_inputs == other.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainFormsErrorParts {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ChainFormsError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.disposition == other.inner.disposition
            && self.inner.context == other.inner.context
            && self.inner.cause == other.inner.cause
            && self.inner.unconsumed_inputs == other.inner.unconsumed_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ChainFormsError {}
