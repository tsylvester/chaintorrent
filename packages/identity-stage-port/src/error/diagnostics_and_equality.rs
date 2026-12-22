//! Secret-free concrete-independent `Debug` and `Display`, `std::error::Error`, and outer `PartialEq`/`Eq` implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{
    IdentityStageError, IdentityStageErrorCause, IdentityStageErrorIdentifierError,
    IdentityStagePostEffectMemberErrorParams, IdentityStagePreEffectMemberErrorParams,
    IdentityStagePreEffectRefusalParams, IdentityStageRefusalDetail,
    IdentityStageUnconsumedInputForm,
};

const OPAQUE_MEMBER_SOURCE_MARKER: &str = "<opaque_member_source>";

struct RefusalDetailDiagnostic<'a>(&'a IdentityStageRefusalDetail);

impl Display for RefusalDetailDiagnostic<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.0 {
            IdentityStageRefusalDetail::ReceiptFormRefusal {
                operation,
                expected_slot,
            } => write!(
                f,
                "receipt_form_refusal(operation={}, expected_slot={})",
                operation.name(),
                expected_slot.name(),
            ),
            IdentityStageRefusalDetail::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            IdentityStageRefusalDetail::ReplayedFailure { outcome } => write!(
                f,
                "replayed_failure(record_version={}, fact_kind={}, fencing_token={}, settled_at_unix_millis={})",
                outcome.record_version().name(),
                outcome.observation().fact_kind().name(),
                outcome.fencing_token().sequence(),
                outcome.settled_at_unix_millis(),
            ),
            IdentityStageRefusalDetail::LiveLeaseConflict => f.write_str("live_lease_conflict"),
            IdentityStageRefusalDetail::KeyPayloadMismatch => f.write_str("key_payload_mismatch"),
            IdentityStageRefusalDetail::AlreadyClaimedSingleUseOutput => {
                f.write_str("already_claimed_single_use_output")
            }
        }
    }
}

impl Debug for RefusalDetailDiagnostic<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl Display for IdentityStageErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unrecognized identity-stage error identifier spelling {:?} for domain {}",
            self.unrecognized_name,
            self.domain.name(),
        )
    }
}

impl Error for IdentityStageErrorIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Debug for IdentityStagePreEffectRefusalParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStagePreEffectRefusalParams")
            .field("detail", &self.detail)
            .field(
                "unconsumed_input_form",
                &IdentityStageUnconsumedInputForm::from_unconsumed_inputs(&self.unconsumed_inputs),
            )
            .finish()
    }
}

impl Debug for IdentityStagePreEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStagePreEffectMemberErrorParams")
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("member_source", &OPAQUE_MEMBER_SOURCE_MARKER)
            .field(
                "unconsumed_input_form",
                &IdentityStageUnconsumedInputForm::from_unconsumed_inputs(&self.unconsumed_inputs),
            )
            .finish()
    }
}

impl Debug for IdentityStagePostEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStagePostEffectMemberErrorParams")
            .field("outcome", &self.outcome)
            .field("failed_capability", &self.failed_capability.name())
            .field("member_source", &OPAQUE_MEMBER_SOURCE_MARKER)
            .finish()
    }
}

impl Debug for IdentityStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("IdentityStageError");
        builder
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance())
            .field("unconsumed_input_form", &self.unconsumed_input_form());
        match &self.cause {
            IdentityStageErrorCause::RefusalDetail(detail) => {
                builder.field("cause", &RefusalDetailDiagnostic(detail.as_ref()));
            }
            IdentityStageErrorCause::MemberSource(_) => {
                builder.field("cause", &OPAQUE_MEMBER_SOURCE_MARKER);
            }
        }
        builder.finish()
    }
}

impl Display for IdentityStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "identity_stage_error(disposition={}, failed_capability={}, recovery_action={}, cause=",
            self.disposition.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
        )?;
        match &self.cause {
            IdentityStageErrorCause::RefusalDetail(detail) => {
                Display::fmt(&RefusalDetailDiagnostic(detail.as_ref()), f)?;
            }
            IdentityStageErrorCause::MemberSource(_) => {
                f.write_str(OPAQUE_MEMBER_SOURCE_MARKER)?;
            }
        }
        write!(
            f,
            ", unconsumed_input_form={:?}, guidance={})",
            self.unconsumed_input_form(),
            self.recovery_action.guidance(),
        )
    }
}

impl Error for IdentityStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            IdentityStageErrorCause::RefusalDetail(_) => None,
            IdentityStageErrorCause::MemberSource(source) => Some(source.as_ref()),
        }
    }
}

impl PartialEq for IdentityStageError {
    fn eq(&self, other: &Self) -> bool {
        let same_cause = match (&self.cause, &other.cause) {
            (
                IdentityStageErrorCause::RefusalDetail(lhs),
                IdentityStageErrorCause::RefusalDetail(rhs),
            ) => lhs == rhs,
            (
                IdentityStageErrorCause::MemberSource(_),
                IdentityStageErrorCause::MemberSource(_),
            ) => true,
            (
                IdentityStageErrorCause::RefusalDetail(_),
                IdentityStageErrorCause::MemberSource(_),
            )
            | (
                IdentityStageErrorCause::MemberSource(_),
                IdentityStageErrorCause::RefusalDetail(_),
            ) => false,
        };
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && self.unconsumed_input_form() == other.unconsumed_input_form()
            && same_cause
    }
}

impl Eq for IdentityStageError {}
