//! Secret-free `Debug`, `Display`, `std::error::Error`, and outer `PartialEq`/`Eq` implementations for [`SubmissionError`], constructor parameters, typed sums, and [`SubmissionErrorRecoverySplit`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface::{
    SubmissionError, SubmissionErrorCause, SubmissionErrorRecoverySplit,
    SubmissionMemberErrorOutcome, SubmissionMemberErrorParams, SubmissionRefusalDetail,
    SubmissionRefusalErrorParams, TypedSubmissionMemberErrorParams, TypedSubmissionRefusal,
    TypedSubmissionRefusalErrorParams,
};
use super::submission_error::optional_signed_intent_eq;

const OPAQUE_MEMBER_SOURCE_DEBUG: &str = "<opaque_member_source>";

impl Debug for SubmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("SubmissionError");
        builder
            .field("disposition", &self.disposition)
            .field("identifier", &self.identifier);
        match &self.cause {
            SubmissionErrorCause::MemberSource(_) => {
                builder.field("cause", &OPAQUE_MEMBER_SOURCE_DEBUG);
            }
            SubmissionErrorCause::RefusalDetail(detail) => {
                builder.field("cause", detail);
            }
        }
        builder
            .field("recovery_action", &self.recovery_action)
            .field(
                "unconsumed_signed_intent",
                &self.unconsumed_signed_intent_form(),
            )
            .finish()
    }
}

impl Display for SubmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let route_name = match self.identifier {
            Some(id) => id.name(),
            None => "unselected",
        };
        let intent_form = self.unconsumed_signed_intent_form();
        match (&self.cause, intent_form) {
            (SubmissionErrorCause::MemberSource(source), Some(form)) => write!(
                f,
                "submission error (disposition={}, route={}, recovery_action={}, unconsumed_signed_intent={}): {source}",
                self.disposition.name(),
                route_name,
                self.recovery_action.name(),
                form.name(),
            ),
            (SubmissionErrorCause::MemberSource(source), None) => write!(
                f,
                "submission error (disposition={}, route={}, recovery_action={}): {source}",
                self.disposition.name(),
                route_name,
                self.recovery_action.name(),
            ),
            (SubmissionErrorCause::RefusalDetail(detail), Some(form)) => write!(
                f,
                "submission error (disposition={}, route={}, recovery_action={}, unconsumed_signed_intent={}): {detail}",
                self.disposition.name(),
                route_name,
                self.recovery_action.name(),
                form.name(),
            ),
            (SubmissionErrorCause::RefusalDetail(detail), None) => write!(
                f,
                "submission error (disposition={}, route={}, recovery_action={}): {detail}",
                self.disposition.name(),
                route_name,
                self.recovery_action.name(),
            ),
        }
    }
}

impl Error for SubmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            SubmissionErrorCause::MemberSource(member) => Some(member.as_ref()),
            SubmissionErrorCause::RefusalDetail(
                SubmissionRefusalDetail::DeclarationValidation(decl_err),
            ) => Some(decl_err.as_ref()),
            SubmissionErrorCause::RefusalDetail(
                SubmissionRefusalDetail::ReceiptFormRefusal { .. }
                | SubmissionRefusalDetail::UnselectedIdentifier { .. }
                | SubmissionRefusalDetail::ReplayedFailure { .. }
                | SubmissionRefusalDetail::LiveLeaseConflict
                | SubmissionRefusalDetail::KeyPayloadMismatch
                | SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput
                | SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused { .. }
                | SubmissionRefusalDetail::UnsponsorableActionRefused { .. }
                | SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused { .. }
                | SubmissionRefusalDetail::ReplayPolicyRefused { .. }
                | SubmissionRefusalDetail::TlsProfileRefused { .. },
            ) => None,
        }
    }
}

impl PartialEq for SubmissionError {
    fn eq(&self, other: &Self) -> bool {
        let causes_match = match (&self.cause, &other.cause) {
            (SubmissionErrorCause::MemberSource(_), SubmissionErrorCause::MemberSource(_)) => true,
            (
                SubmissionErrorCause::RefusalDetail(left),
                SubmissionErrorCause::RefusalDetail(right),
            ) => left == right,
            (SubmissionErrorCause::MemberSource(_), SubmissionErrorCause::RefusalDetail(_))
            | (SubmissionErrorCause::RefusalDetail(_), SubmissionErrorCause::MemberSource(_)) => {
                false
            }
        };
        self.disposition == other.disposition
            && self.identifier == other.identifier
            && self.recovery_action == other.recovery_action
            && causes_match
            && optional_signed_intent_eq(
                self.unconsumed_signed_intent.as_deref(),
                other.unconsumed_signed_intent.as_deref(),
            )
    }
}

impl Eq for SubmissionError {}

impl Debug for SubmissionMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionMemberErrorParams")
            .field("disposition", &self.disposition)
            .field("identifier", &self.identifier)
            .field("recovery_action", &self.recovery_action)
            .field("member_source", &OPAQUE_MEMBER_SOURCE_DEBUG)
            .field(
                "unconsumed_signed_intent",
                &self
                    .unconsumed_signed_intent
                    .as_ref()
                    .map(SignedIntentProduct::form_descriptor),
            )
            .finish()
    }
}

impl Debug for SubmissionRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionRefusalErrorParams")
            .field("disposition", &self.disposition)
            .field("identifier", &self.identifier)
            .field("refusal_detail", &self.refusal_detail)
            .field(
                "unconsumed_signed_intent",
                &self
                    .unconsumed_signed_intent
                    .as_ref()
                    .map(SignedIntentProduct::form_descriptor),
            )
            .finish()
    }
}

impl Debug for SubmissionMemberErrorOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValueRefusal {
                recovery_action,
                unconsumed_signed_intent,
            } => f
                .debug_struct("ValueRefusal")
                .field("recovery_action", recovery_action)
                .field(
                    "unconsumed_signed_intent",
                    &unconsumed_signed_intent
                        .as_ref()
                        .map(SignedIntentProduct::form_descriptor),
                )
                .finish(),
            Self::PreEffectFailure {
                recovery_action,
                unconsumed_signed_intent,
            } => f
                .debug_struct("PreEffectFailure")
                .field("recovery_action", recovery_action)
                .field(
                    "unconsumed_signed_intent",
                    &unconsumed_signed_intent
                        .as_ref()
                        .map(SignedIntentProduct::form_descriptor),
                )
                .finish(),
            Self::SettledPostEffectFailure { recovery_action } => f
                .debug_struct("SettledPostEffectFailure")
                .field("recovery_action", recovery_action)
                .finish(),
            Self::AmbiguousInFlightFailure { recovery_action } => f
                .debug_struct("AmbiguousInFlightFailure")
                .field("recovery_action", recovery_action)
                .finish(),
        }
    }
}

impl PartialEq for SubmissionMemberErrorOutcome {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::ValueRefusal {
                    recovery_action: left_action,
                    unconsumed_signed_intent: left_intent,
                },
                Self::ValueRefusal {
                    recovery_action: right_action,
                    unconsumed_signed_intent: right_intent,
                },
            ) => {
                left_action == right_action
                    && optional_signed_intent_eq(left_intent.as_ref(), right_intent.as_ref())
            }
            (
                Self::PreEffectFailure {
                    recovery_action: left_action,
                    unconsumed_signed_intent: left_intent,
                },
                Self::PreEffectFailure {
                    recovery_action: right_action,
                    unconsumed_signed_intent: right_intent,
                },
            ) => {
                left_action == right_action
                    && optional_signed_intent_eq(left_intent.as_ref(), right_intent.as_ref())
            }
            (
                Self::SettledPostEffectFailure {
                    recovery_action: left_action,
                },
                Self::SettledPostEffectFailure {
                    recovery_action: right_action,
                },
            ) => left_action == right_action,
            (
                Self::AmbiguousInFlightFailure {
                    recovery_action: left_action,
                },
                Self::AmbiguousInFlightFailure {
                    recovery_action: right_action,
                },
            ) => left_action == right_action,
            (
                Self::ValueRefusal { .. },
                Self::PreEffectFailure { .. }
                | Self::SettledPostEffectFailure { .. }
                | Self::AmbiguousInFlightFailure { .. },
            )
            | (
                Self::PreEffectFailure { .. },
                Self::ValueRefusal { .. }
                | Self::SettledPostEffectFailure { .. }
                | Self::AmbiguousInFlightFailure { .. },
            )
            | (
                Self::SettledPostEffectFailure { .. },
                Self::ValueRefusal { .. }
                | Self::PreEffectFailure { .. }
                | Self::AmbiguousInFlightFailure { .. },
            )
            | (
                Self::AmbiguousInFlightFailure { .. },
                Self::ValueRefusal { .. }
                | Self::PreEffectFailure { .. }
                | Self::SettledPostEffectFailure { .. },
            ) => false,
        }
    }
}

impl Eq for SubmissionMemberErrorOutcome {}

impl Debug for TypedSubmissionMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedSubmissionMemberErrorParams")
            .field("identifier", &self.identifier)
            .field("member_source", &OPAQUE_MEMBER_SOURCE_DEBUG)
            .field("outcome", &self.outcome)
            .finish()
    }
}

impl Debug for TypedSubmissionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreEffect {
                disposition,
                identifier,
                detail,
                unconsumed_signed_intent,
            } => f
                .debug_struct("PreEffect")
                .field("disposition", disposition)
                .field("identifier", identifier)
                .field("detail", detail)
                .field(
                    "unconsumed_signed_intent",
                    &unconsumed_signed_intent
                        .as_ref()
                        .map(SignedIntentProduct::form_descriptor),
                )
                .finish(),
            Self::UnselectedIdentifier {
                disposition,
                identifier,
                attribution,
                unconsumed_signed_intent,
            } => f
                .debug_struct("UnselectedIdentifier")
                .field("disposition", disposition)
                .field("identifier", identifier)
                .field("attribution", attribution)
                .field(
                    "unconsumed_signed_intent",
                    &unconsumed_signed_intent
                        .as_ref()
                        .map(SignedIntentProduct::form_descriptor),
                )
                .finish(),
            Self::PreEffectLiveLeaseConflict {
                identifier,
                unconsumed_signed_intent,
            } => f
                .debug_struct("PreEffectLiveLeaseConflict")
                .field("identifier", identifier)
                .field(
                    "unconsumed_signed_intent",
                    &unconsumed_signed_intent
                        .as_ref()
                        .map(SignedIntentProduct::form_descriptor),
                )
                .finish(),
            Self::AmbiguousLiveLeaseConflict { identifier } => f
                .debug_struct("AmbiguousLiveLeaseConflict")
                .field("identifier", identifier)
                .finish(),
            Self::ReplayedFailure {
                identifier,
                outcome,
            } => f
                .debug_struct("ReplayedFailure")
                .field("identifier", identifier)
                .field("outcome", outcome)
                .finish(),
            Self::AlreadyClaimedSingleUseOutput { identifier } => f
                .debug_struct("AlreadyClaimedSingleUseOutput")
                .field("identifier", identifier)
                .finish(),
        }
    }
}

impl PartialEq for TypedSubmissionRefusal {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::PreEffect {
                    disposition: l_disp,
                    identifier: l_id,
                    detail: l_detail,
                    unconsumed_signed_intent: l_intent,
                },
                Self::PreEffect {
                    disposition: r_disp,
                    identifier: r_id,
                    detail: r_detail,
                    unconsumed_signed_intent: r_intent,
                },
            ) => {
                l_disp == r_disp
                    && l_id == r_id
                    && l_detail == r_detail
                    && optional_signed_intent_eq(l_intent.as_ref(), r_intent.as_ref())
            }
            (
                Self::UnselectedIdentifier {
                    disposition: l_disp,
                    identifier: l_id,
                    attribution: l_attr,
                    unconsumed_signed_intent: l_intent,
                },
                Self::UnselectedIdentifier {
                    disposition: r_disp,
                    identifier: r_id,
                    attribution: r_attr,
                    unconsumed_signed_intent: r_intent,
                },
            ) => {
                l_disp == r_disp
                    && l_id == r_id
                    && l_attr == r_attr
                    && optional_signed_intent_eq(l_intent.as_ref(), r_intent.as_ref())
            }
            (
                Self::PreEffectLiveLeaseConflict {
                    identifier: l_id,
                    unconsumed_signed_intent: l_intent,
                },
                Self::PreEffectLiveLeaseConflict {
                    identifier: r_id,
                    unconsumed_signed_intent: r_intent,
                },
            ) => l_id == r_id && optional_signed_intent_eq(l_intent.as_ref(), r_intent.as_ref()),
            (
                Self::AmbiguousLiveLeaseConflict { identifier: l_id },
                Self::AmbiguousLiveLeaseConflict { identifier: r_id },
            )
            | (
                Self::AlreadyClaimedSingleUseOutput { identifier: l_id },
                Self::AlreadyClaimedSingleUseOutput { identifier: r_id },
            ) => l_id == r_id,
            (
                Self::ReplayedFailure {
                    identifier: l_id,
                    outcome: l_outcome,
                },
                Self::ReplayedFailure {
                    identifier: r_id,
                    outcome: r_outcome,
                },
            ) => l_id == r_id && l_outcome == r_outcome,
            (
                Self::PreEffect { .. },
                Self::UnselectedIdentifier { .. }
                | Self::PreEffectLiveLeaseConflict { .. }
                | Self::AmbiguousLiveLeaseConflict { .. }
                | Self::ReplayedFailure { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::UnselectedIdentifier { .. },
                Self::PreEffect { .. }
                | Self::PreEffectLiveLeaseConflict { .. }
                | Self::AmbiguousLiveLeaseConflict { .. }
                | Self::ReplayedFailure { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::PreEffectLiveLeaseConflict { .. },
                Self::PreEffect { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::AmbiguousLiveLeaseConflict { .. }
                | Self::ReplayedFailure { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::AmbiguousLiveLeaseConflict { .. },
                Self::PreEffect { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::PreEffectLiveLeaseConflict { .. }
                | Self::ReplayedFailure { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::ReplayedFailure { .. },
                Self::PreEffect { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::PreEffectLiveLeaseConflict { .. }
                | Self::AmbiguousLiveLeaseConflict { .. }
                | Self::AlreadyClaimedSingleUseOutput { .. },
            )
            | (
                Self::AlreadyClaimedSingleUseOutput { .. },
                Self::PreEffect { .. }
                | Self::UnselectedIdentifier { .. }
                | Self::PreEffectLiveLeaseConflict { .. }
                | Self::AmbiguousLiveLeaseConflict { .. }
                | Self::ReplayedFailure { .. },
            ) => false,
        }
    }
}

impl Eq for TypedSubmissionRefusal {}

impl Debug for TypedSubmissionRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedSubmissionRefusalErrorParams")
            .field("refusal", &self.refusal)
            .finish()
    }
}

impl PartialEq for TypedSubmissionRefusalErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.refusal == other.refusal
    }
}

impl Eq for TypedSubmissionRefusalErrorParams {}

impl Debug for SubmissionErrorRecoverySplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionErrorRecoverySplit")
            .field("error_without_input", &self.error_without_input)
            .field(
                "unconsumed_signed_intent",
                &self
                    .unconsumed_signed_intent
                    .as_ref()
                    .map(SignedIntentProduct::form_descriptor),
            )
            .finish()
    }
}

impl PartialEq for SubmissionErrorRecoverySplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_input == other.error_without_input
            && optional_signed_intent_eq(
                self.unconsumed_signed_intent.as_ref(),
                other.unconsumed_signed_intent.as_ref(),
            )
    }
}

impl Eq for SubmissionErrorRecoverySplit {}
