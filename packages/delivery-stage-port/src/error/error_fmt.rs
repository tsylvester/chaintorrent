//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`DeliveryStageError`] and [`DeliveryStageErrorIdentifierError`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{DeliveryStageErrorIdentifierError, DeliveryStageRefusalDetail};
use super::interface_error::{DeliveryStageError, DeliveryStageErrorCause};

fn fmt_refusal_detail(detail: &DeliveryStageRefusalDetail, f: &mut Formatter<'_>) -> fmt::Result {
    match detail {
        DeliveryStageRefusalDetail::ReceiptFormRefusal {
            operation_kind,
            expected_slot,
            rejected_form,
        } => {
            write!(
                f,
                "{}(operation_kind={}, expected_slot={}, rejected_form=",
                detail.kind().name(),
                operation_kind.name(),
                expected_slot.name(),
            )?;
            match rejected_form {
                Some(form) => write!(f, "{})", form.operation_kind().name()),
                None => f.write_str("none)"),
            }
        }
        DeliveryStageRefusalDetail::HolderAssistedGrantEntitlementScopeRefusal {
            credential_form,
        } => write!(
            f,
            "{}(credential_form={})",
            detail.kind().name(),
            credential_form.name(),
        ),
        DeliveryStageRefusalDetail::UnselectedIdentifier { identifier } => write!(
            f,
            "{}(identifier={})",
            detail.kind().name(),
            identifier.name(),
        ),
        DeliveryStageRefusalDetail::ReplayedFailure { outcome } => write!(
            f,
            "{}(record_version={}, fact_kind={}, fencing_token={}, settled_at_unix_millis={})",
            detail.kind().name(),
            outcome.record_version().name(),
            outcome.observation().fact_kind().name(),
            outcome.fencing_token().sequence(),
            outcome.settled_at_unix_millis(),
        ),
        DeliveryStageRefusalDetail::LiveLeaseConflict => f.write_str(detail.kind().name()),
        DeliveryStageRefusalDetail::KeyPayloadMismatch => f.write_str(detail.kind().name()),
        DeliveryStageRefusalDetail::AlreadyClaimedSingleUseOutput { output_slot } => write!(
            f,
            "{}(output_slot={})",
            detail.kind().name(),
            output_slot.name(),
        ),
    }
}

impl Debug for DeliveryStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("DeliveryStageError");
        s.field("disposition", &self.state.disposition.name())
            .field("operation_kind", &self.state.operation_kind.name())
            .field("failed_capability", &self.state.failed_capability.name())
            .field("recovery_action", &self.state.recovery_action.name());
        match &self.state.cause {
            DeliveryStageErrorCause::RefusalDetail(detail) => {
                s.field("refusal_kind", &detail.kind().name())
                    .field("refusal_detail", detail);
            }
            DeliveryStageErrorCause::MemberSource(source) => {
                s.field("cause", &"opaque_member_source")
                    .field("member_source", source);
            }
        }
        s.field("unconsumed_inputs", &self.state.unconsumed_inputs)
            .finish()
    }
}

impl Display for DeliveryStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "delivery stage {} during {} in capability {} (recovery: {}; cause: ",
            self.state.disposition.name(),
            self.state.operation_kind.name(),
            self.state.failed_capability.name(),
            self.state.recovery_action.name(),
        )?;
        match &self.state.cause {
            DeliveryStageErrorCause::RefusalDetail(detail) => fmt_refusal_detail(detail, f)?,
            DeliveryStageErrorCause::MemberSource(source) => {
                write!(f, "member_source={source}")?;
            }
        }
        if let Some(inputs) = &self.state.unconsumed_inputs {
            write!(f, "; unconsumed_inputs={inputs}")?;
        }
        f.write_str(")")
    }
}

impl Error for DeliveryStageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.state.cause {
            DeliveryStageErrorCause::MemberSource(source) => Some(source.as_ref()),
            DeliveryStageErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl Display for DeliveryStageErrorIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized delivery-stage error identifier name '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid delivery-stage error identifier wire code {wire_code} for domain '{}'",
                domain.name()
            ),
        }
    }
}

impl Error for DeliveryStageErrorIdentifierError {}
