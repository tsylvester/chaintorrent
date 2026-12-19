//! Secret-free [`Debug`], [`Display`], [`std::error::Error`], outer [`PartialEq`]/[`Eq`], and test-configuration constant-time wrapper equality implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::declaration::AtRestRecoverableInput;

#[cfg(any(test, feature = "test-support"))]
use super::interface::SampleAtRestMemberError;
use super::interface::{
    AtRestCipherCause, AtRestCipherError, AtRestCipherErrorConstructorError,
    AtRestCipherErrorConstructorParams, AtRestCipherErrorNewParams, AtRestCipherErrorSplit,
    AtRestCipherErrorValidationReason, AtRestCipherRefusalDetail, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestRecoverableInputDescriptors,
};

fn format_subject_descriptor_label(
    descriptors: Option<AtRestRecoverableInputDescriptors>,
) -> &'static str {
    match descriptors.and_then(AtRestRecoverableInputDescriptors::subject_form) {
        Some(form) => form.target_kind().name(),
        None => "none",
    }
}

fn has_session_key_descriptor(descriptors: Option<AtRestRecoverableInputDescriptors>) -> bool {
    descriptors.is_some_and(|desc| desc.pairwise_session_key_form().is_some())
}

impl Display for AtRestCipherRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(f, "{}: slot={}", self.kind().name(), expected_slot.name())
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{}: member={}", self.kind().name(), identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{}: version={}, fact_kind={}, fencing_token={}, settled_at_unix_millis={}",
                self.kind().name(),
                outcome.record_version().name(),
                outcome.observation().fact_kind().name(),
                outcome.fencing_token(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => write!(f, "{}", self.kind().name()),
        }
    }
}

impl Display for AtRestLiveRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.into_refusal_detail(), f)
    }
}

impl Debug for AtRestCipherCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => f
                .debug_struct("MemberSource")
                .field("cause_kind", &self.kind().name())
                .field("member_identifier", &member_identifier.name())
                .field("source", source)
                .finish(),
            Self::RefusalDetail(detail) => f.debug_tuple("RefusalDetail").field(detail).finish(),
        }
    }
}

impl Display for AtRestCipherCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => write!(f, "member {} failed: {source}", member_identifier.name()),
            Self::RefusalDetail(detail) => Display::fmt(detail, f),
        }
    }
}

impl Display for AtRestCipherErrorValidationReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' in domain {}",
                domain.name()
            ),
            Self::RecoverableInputForbiddenForDisposition { disposition } => write!(
                f,
                "recoverable_input is forbidden under disposition {}",
                disposition.name()
            ),
            Self::ReplayedFailureCannotCarryRecoverableInput => write!(
                f,
                "replayed_failure cannot carry unconsumed recoverable_input wrappers"
            ),
        }
    }
}

impl Error for AtRestCipherErrorValidationReason {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for AtRestCipherTypedFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreEffectMember {
                disposition,
                member_identifier,
                source,
                recoverable_input,
            } => {
                let descriptors = recoverable_input
                    .as_ref()
                    .map(AtRestRecoverableInputDescriptors::from_recoverable_input);
                f.debug_struct("PreEffectMember")
                    .field("disposition", &disposition.name())
                    .field("member_identifier", &member_identifier.name())
                    .field("source", source)
                    .field("recoverable_input_descriptors", &descriptors)
                    .finish()
            }
            Self::PostEffectMember {
                disposition,
                member_identifier,
                source,
            } => f
                .debug_struct("PostEffectMember")
                .field("disposition", &disposition.name())
                .field("member_identifier", &member_identifier.name())
                .field("source", source)
                .finish(),
            Self::PreEffectRefusal {
                disposition,
                detail,
                recoverable_input,
            } => {
                let descriptors = recoverable_input
                    .as_ref()
                    .map(AtRestRecoverableInputDescriptors::from_recoverable_input);
                f.debug_struct("PreEffectRefusal")
                    .field("disposition", &disposition.name())
                    .field("detail", detail)
                    .field("recoverable_input_descriptors", &descriptors)
                    .finish()
            }
            Self::PostEffectRefusal {
                disposition,
                detail,
            } => f
                .debug_struct("PostEffectRefusal")
                .field("disposition", &disposition.name())
                .field("detail", detail)
                .finish(),
            Self::ReplayedSettlement {
                disposition,
                outcome,
            } => f
                .debug_struct("ReplayedSettlement")
                .field("disposition", &disposition.name())
                .field("outcome", outcome)
                .finish(),
        }
    }
}

impl Debug for AtRestCipherErrorNewParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestCipherErrorNewParams")
            .field("operation", &self.operation.name())
            .field("failure", &self.failure)
            .finish()
    }
}

impl Debug for AtRestCipherErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let descriptors = self
            .recoverable_input
            .as_ref()
            .map(AtRestRecoverableInputDescriptors::from_recoverable_input);
        f.debug_struct("AtRestCipherErrorConstructorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("cause", &self.cause)
            .field("recoverable_input_descriptors", &descriptors)
            .finish()
    }
}

impl Debug for AtRestCipherErrorConstructorError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestCipherErrorConstructorError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_input_descriptors",
                &self.unconsumed_input_descriptors(),
            )
            .finish()
    }
}

impl Display for AtRestCipherErrorConstructorError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let descriptors = Some(self.unconsumed_input_descriptors());
        let subject_name = format_subject_descriptor_label(descriptors);
        let has_session_key = has_session_key_descriptor(descriptors);
        write!(
            f,
            "at-rest cipher error construction refused (unconsumed_subject={subject_name}, unconsumed_session_key={has_session_key}): {}",
            self.reason
        )
    }
}

impl Error for AtRestCipherErrorConstructorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl Debug for AtRestCipherErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let descriptors = self
            .unconsumed_input
            .as_ref()
            .map(AtRestRecoverableInputDescriptors::from_recoverable_input);
        f.debug_struct("AtRestCipherErrorSplit")
            .field("error", &self.error)
            .field("unconsumed_input_descriptors", &descriptors)
            .finish()
    }
}

impl Debug for AtRestCipherError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestCipherError")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("cause", &self.cause)
            .field(
                "recoverable_input_descriptors",
                &self.recoverable_input_descriptors(),
            )
            .finish()
    }
}

impl Display for AtRestCipherError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let descriptors = self.recoverable_input_descriptors();
        let subject_name = format_subject_descriptor_label(descriptors);
        let has_session_key = has_session_key_descriptor(descriptors);
        write!(
            f,
            "at-rest cipher {} failed during {} (recoverable_subject={subject_name}, recoverable_session_key={has_session_key}): {}",
            self.disposition.name(),
            self.operation.name(),
            self.cause
        )
    }
}

impl Error for AtRestCipherError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            AtRestCipherCause::MemberSource { source, .. } => Some(&**source),
            AtRestCipherCause::RefusalDetail(_) => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Display for SampleAtRestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample member {} failed during {} on slot {}",
            self.member_identifier.name(),
            self.operation.name(),
            self.offending_slot.name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Error for SampleAtRestMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl PartialEq for AtRestCipherCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::MemberSource {
                    member_identifier: left_id,
                    source: _,
                },
                Self::MemberSource {
                    member_identifier: right_id,
                    source: _,
                },
            ) => left_id == right_id,
            (Self::RefusalDetail(left_detail), Self::RefusalDetail(right_detail)) => {
                left_detail == right_detail
            }
            (Self::MemberSource { .. }, Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource { .. }) => false,
        }
    }
}

impl Eq for AtRestCipherCause {}

#[cfg(not(any(test, feature = "test-support")))]
fn recoverable_inputs_equal(
    left: Option<&AtRestRecoverableInput>,
    right: Option<&AtRestRecoverableInput>,
) -> bool {
    left.map(AtRestRecoverableInputDescriptors::from_recoverable_input)
        == right.map(AtRestRecoverableInputDescriptors::from_recoverable_input)
}

#[cfg(any(test, feature = "test-support"))]
fn recoverable_inputs_equal(
    left: Option<&AtRestRecoverableInput>,
    right: Option<&AtRestRecoverableInput>,
) -> bool {
    left == right
}

impl PartialEq for AtRestCipherTypedFailure {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::PreEffectMember {
                    disposition: l_disp,
                    member_identifier: l_id,
                    source: _,
                    recoverable_input: l_rec,
                },
                Self::PreEffectMember {
                    disposition: r_disp,
                    member_identifier: r_id,
                    source: _,
                    recoverable_input: r_rec,
                },
            ) => {
                l_disp == r_disp
                    && l_id == r_id
                    && recoverable_inputs_equal(l_rec.as_ref(), r_rec.as_ref())
            }
            (
                Self::PostEffectMember {
                    disposition: l_disp,
                    member_identifier: l_id,
                    source: _,
                },
                Self::PostEffectMember {
                    disposition: r_disp,
                    member_identifier: r_id,
                    source: _,
                },
            ) => l_disp == r_disp && l_id == r_id,
            (
                Self::PreEffectRefusal {
                    disposition: l_disp,
                    detail: l_det,
                    recoverable_input: l_rec,
                },
                Self::PreEffectRefusal {
                    disposition: r_disp,
                    detail: r_det,
                    recoverable_input: r_rec,
                },
            ) => {
                l_disp == r_disp
                    && l_det == r_det
                    && recoverable_inputs_equal(l_rec.as_ref(), r_rec.as_ref())
            }
            (
                Self::PostEffectRefusal {
                    disposition: l_disp,
                    detail: l_det,
                },
                Self::PostEffectRefusal {
                    disposition: r_disp,
                    detail: r_det,
                },
            ) => l_disp == r_disp && l_det == r_det,
            (
                Self::ReplayedSettlement {
                    disposition: l_disp,
                    outcome: l_out,
                },
                Self::ReplayedSettlement {
                    disposition: r_disp,
                    outcome: r_out,
                },
            ) => l_disp == r_disp && l_out == r_out,
            (
                Self::PreEffectMember { .. },
                Self::PostEffectMember { .. }
                | Self::PreEffectRefusal { .. }
                | Self::PostEffectRefusal { .. }
                | Self::ReplayedSettlement { .. },
            )
            | (
                Self::PostEffectMember { .. },
                Self::PreEffectMember { .. }
                | Self::PreEffectRefusal { .. }
                | Self::PostEffectRefusal { .. }
                | Self::ReplayedSettlement { .. },
            )
            | (
                Self::PreEffectRefusal { .. },
                Self::PreEffectMember { .. }
                | Self::PostEffectMember { .. }
                | Self::PostEffectRefusal { .. }
                | Self::ReplayedSettlement { .. },
            )
            | (
                Self::PostEffectRefusal { .. },
                Self::PreEffectMember { .. }
                | Self::PostEffectMember { .. }
                | Self::PreEffectRefusal { .. }
                | Self::ReplayedSettlement { .. },
            )
            | (
                Self::ReplayedSettlement { .. },
                Self::PreEffectMember { .. }
                | Self::PostEffectMember { .. }
                | Self::PreEffectRefusal { .. }
                | Self::PostEffectRefusal { .. },
            ) => false,
        }
    }
}

impl Eq for AtRestCipherTypedFailure {}

impl PartialEq for AtRestCipherErrorNewParams {
    fn eq(&self, other: &Self) -> bool {
        self.operation == other.operation && self.failure == other.failure
    }
}

impl Eq for AtRestCipherErrorNewParams {}

#[cfg(not(any(test, feature = "test-support")))]
impl PartialEq for AtRestCipherErrorConstructorError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_input_descriptors() == other.unconsumed_input_descriptors()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for AtRestCipherErrorConstructorError {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let reason_eq = subtle::Choice::from(u8::from(self.reason == other.reason));
        let input_eq = subtle::ConstantTimeEq::ct_eq(
            self.unconsumed_input.as_ref(),
            other.unconsumed_input.as_ref(),
        );
        reason_eq & input_eq
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for AtRestCipherErrorConstructorError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

impl Eq for AtRestCipherErrorConstructorError {}

impl PartialEq for AtRestCipherError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation == other.operation
            && self.cause == other.cause
            && recoverable_inputs_equal(
                self.recoverable_input.as_deref(),
                other.recoverable_input.as_deref(),
            )
    }
}

impl Eq for AtRestCipherError {}

impl PartialEq for AtRestCipherErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error == other.error
            && recoverable_inputs_equal(
                self.unconsumed_input.as_ref(),
                other.unconsumed_input.as_ref(),
            )
    }
}

impl Eq for AtRestCipherErrorSplit {}
