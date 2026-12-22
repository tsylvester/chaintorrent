//! Secret-safe `Display` and `Debug` formatting and `std::error::Error::source` chaining for [`IdentityError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{IdentityError, IdentityErrorCause, IdentityRefusalDetail};

impl Display for IdentityError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "identity error [disposition={}, operation={}, capability_layer={}, recovery_action={}]: ",
            self.disposition.name(),
            self.operation.name(),
            self.capability_layer.name(),
            self.recovery_action.name()
        )?;
        match &self.cause {
            IdentityErrorCause::RefusalDetail(detail) => write!(f, "{detail}")?,
            IdentityErrorCause::MemberSource(member_source) => {
                write!(f, "member_source({member_source})")?
            }
        }
        write!(f, " | guidance: {}", self.recovery_action.guidance())?;
        let forms = self.unconsumed_single_use_forms();
        if !forms.is_empty() {
            f.write_str(" | unconsumed_single_use_forms=[")?;
            for (index, form) in forms.iter().enumerate() {
                if index > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{form}")?;
            }
            f.write_str("]")?;
        }
        Ok(())
    }
}

impl Debug for IdentityError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let unconsumed_single_use_forms = self.unconsumed_single_use_forms();
        f.debug_struct("IdentityError")
            .field("disposition", &self.disposition)
            .field("operation", &self.operation)
            .field("capability_layer", &self.capability_layer)
            .field("recovery_action", &self.recovery_action)
            .field("cause", &self.cause)
            .field("unconsumed_single_use_forms", &unconsumed_single_use_forms)
            .finish()
    }
}

impl Error for IdentityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            IdentityErrorCause::MemberSource(member_source) => Some(member_source.as_ref()),
            IdentityErrorCause::RefusalDetail(IdentityRefusalDetail::Declaration(
                declaration_error,
            )) => Some(declaration_error),
            IdentityErrorCause::RefusalDetail(
                IdentityRefusalDetail::ReceiptFormRefusal { .. }
                | IdentityRefusalDetail::UnselectedIdentifier { .. }
                | IdentityRefusalDetail::ReplayedFailure { .. }
                | IdentityRefusalDetail::LiveLeaseConflict
                | IdentityRefusalDetail::KeyPayloadMismatch
                | IdentityRefusalDetail::AlreadyClaimedSingleUseOutput
                | IdentityRefusalDetail::SlotRelationRefusal { .. },
            ) => None,
        }
    }
}
