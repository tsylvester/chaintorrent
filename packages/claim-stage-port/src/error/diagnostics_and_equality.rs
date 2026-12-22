//! Concrete-independent outer `PartialEq`/`Eq`, `std::error::Error::source`, and secret-free bypass-free `Display`/`Debug` for [`ClaimStageError`] and move-only constructor parameter structs in [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface_error::{
    ClaimStageError, ClaimStageErrorCause, ClaimStagePostEffectMemberErrorParams,
    ClaimStagePreEffectMemberErrorParams, ClaimStagePreEffectRefusalParams,
};
use super::interface_identifiers::ClaimStageRefusalDetail;
use super::interface_inputs::{
    BoundedRecoveredPieceGroupKeysConstructorParams, SingleRecoveredPieceGroupKeyParams,
};

struct RefusalDetailDebug<'a>(&'a ClaimStageRefusalDetail);

impl Debug for RefusalDetailDebug<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.0 {
            ClaimStageRefusalDetail::ReceiptFormRefusal {
                operation,
                expected_slot,
            } => f
                .debug_struct("ReceiptFormRefusal")
                .field("operation", &operation.name())
                .field("expected_slot", &expected_slot.name())
                .finish(),
            ClaimStageRefusalDetail::UnselectedIdentifier { identifier } => f
                .debug_struct("UnselectedIdentifier")
                .field("identifier", &identifier.name())
                .finish(),
            ClaimStageRefusalDetail::ReplayedFailure { outcome } => f
                .debug_struct("ReplayedFailure")
                .field("record_version", &outcome.record_version().name())
                .field(
                    "fencing_token_sequence",
                    &outcome.fencing_token().sequence(),
                )
                .field("settled_at_unix_millis", &outcome.settled_at_unix_millis())
                .field("fact_kind", &outcome.observation().fact_kind().name())
                .field(
                    "observed_at_unix_millis",
                    &outcome.observation().observed_at_unix_millis(),
                )
                .field(
                    "observed_fact_byte_len",
                    &outcome.observation().observed_fact_bytes().len(),
                )
                .finish(),
            ClaimStageRefusalDetail::LiveLeaseConflict => f.write_str("LiveLeaseConflict"),
            ClaimStageRefusalDetail::KeyPayloadMismatch => f.write_str("KeyPayloadMismatch"),
            ClaimStageRefusalDetail::AlreadyClaimedSingleUseOutput => {
                f.write_str("AlreadyClaimedSingleUseOutput")
            }
        }
    }
}

fn fmt_refusal_detail_display(
    detail: &ClaimStageRefusalDetail,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    match detail {
        ClaimStageRefusalDetail::ReceiptFormRefusal {
            operation,
            expected_slot,
        } => write!(
            f,
            "refusal_detail={}(operation={}, expected_slot={})",
            detail.kind().name(),
            operation.name(),
            expected_slot.name()
        ),
        ClaimStageRefusalDetail::UnselectedIdentifier { identifier } => write!(
            f,
            "refusal_detail={}(identifier={})",
            detail.kind().name(),
            identifier.name()
        ),
        ClaimStageRefusalDetail::ReplayedFailure { outcome } => write!(
            f,
            "refusal_detail={}(record_version={}, fencing_token_sequence={}, settled_at_unix_millis={}, fact_kind={}, observed_at_unix_millis={}, observed_fact_byte_len={})",
            detail.kind().name(),
            outcome.record_version().name(),
            outcome.fencing_token().sequence(),
            outcome.settled_at_unix_millis(),
            outcome.observation().fact_kind().name(),
            outcome.observation().observed_at_unix_millis(),
            outcome.observation().observed_fact_bytes().len()
        ),
        ClaimStageRefusalDetail::LiveLeaseConflict
        | ClaimStageRefusalDetail::KeyPayloadMismatch
        | ClaimStageRefusalDetail::AlreadyClaimedSingleUseOutput => {
            write!(f, "refusal_detail={}", detail.kind().name())
        }
    }
}

impl PartialEq for ClaimStageError {
    fn eq(&self, other: &Self) -> bool {
        let same_cause = match (&self.cause, &other.cause) {
            (
                ClaimStageErrorCause::RefusalDetail(lhs),
                ClaimStageErrorCause::RefusalDetail(rhs),
            ) => lhs == rhs,
            (ClaimStageErrorCause::MemberSource(_), ClaimStageErrorCause::MemberSource(_)) => true,
            (ClaimStageErrorCause::RefusalDetail(_), ClaimStageErrorCause::MemberSource(_))
            | (ClaimStageErrorCause::MemberSource(_), ClaimStageErrorCause::RefusalDetail(_)) => {
                false
            }
        };
        self.disposition == other.disposition
            && self.failed_capability == other.failed_capability
            && self.recovery_action == other.recovery_action
            && self.unconsumed_input_form() == other.unconsumed_input_form()
            && same_cause
    }
}

impl Eq for ClaimStageError {}

impl Error for ClaimStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            ClaimStageErrorCause::RefusalDetail(_) => None,
            ClaimStageErrorCause::MemberSource(source) => Some(source.as_ref()),
        }
    }
}

impl Display for ClaimStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "claim_stage_error(disposition={}, failed_capability={}, recovery_action={}, guidance=\"{}\", unconsumed_input_form={:?}, ",
            self.disposition.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.recovery_action.guidance(),
            self.unconsumed_input_form()
        )?;
        match &self.cause {
            ClaimStageErrorCause::RefusalDetail(detail) => fmt_refusal_detail_display(detail, f)?,
            ClaimStageErrorCause::MemberSource(_) => f.write_str("cause=<opaque_member_source>")?,
        }
        f.write_str(")")
    }
}

impl Debug for ClaimStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("ClaimStageError");
        builder
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance())
            .field("unconsumed_input_form", &self.unconsumed_input_form());
        match &self.cause {
            ClaimStageErrorCause::RefusalDetail(detail) => {
                builder.field("refusal_detail", &RefusalDetailDebug(detail));
            }
            ClaimStageErrorCause::MemberSource(_) => {
                builder.field("member_source", &"<opaque_member_source>");
            }
        }
        builder.finish()
    }
}

impl Debug for ClaimStagePreEffectRefusalParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStagePreEffectRefusalParams")
            .field("detail", &self.detail)
            .field(
                "unconsumed_input_form",
                &self.unconsumed_inputs.form_summary(),
            )
            .finish()
    }
}

impl Debug for ClaimStagePreEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStagePreEffectMemberErrorParams")
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("member_source", &"<opaque_member_source>")
            .field(
                "unconsumed_input_form",
                &self.unconsumed_inputs.form_summary(),
            )
            .finish()
    }
}

impl Debug for ClaimStagePostEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStagePostEffectMemberErrorParams")
            .field("outcome", &self.outcome)
            .field("failed_capability", &self.failed_capability.name())
            .field("member_source", &"<opaque_member_source>")
            .finish()
    }
}

impl Debug for BoundedRecoveredPieceGroupKeysConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let forms: Vec<_> = self
            .piece_group_keys
            .iter()
            .map(protocol_products::capsule_and_key_forms::SingleUsePieceGroupKeyProduct::form_descriptor)
            .collect();
        f.debug_struct("BoundedRecoveredPieceGroupKeysConstructorParams")
            .field("count", &self.piece_group_keys.len())
            .field("form_descriptors", &forms)
            .finish()
    }
}

impl Debug for SingleRecoveredPieceGroupKeyParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleRecoveredPieceGroupKeyParams")
            .field(
                "piece_group_key_form",
                &self.piece_group_key.form_descriptor(),
            )
            .finish()
    }
}
