//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`super::PlatformPathsError`], [`super::PlatformPathsErrorAdmissionError`], and [`super::PlatformPathsErrorConstructionError`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{PlatformPathsIdentifier, StoreRootKind};

use super::interface::{
    BorrowedStdError, PlatformPathsError, PlatformPathsErrorAdmissionError,
    PlatformPathsErrorCause, PlatformPathsErrorConstructionError,
    PlatformPathsErrorInvalidRecoveryReason, PlatformPathsRefusalDetail,
};

fn fmt_single_use_forms(
    f: &mut std::fmt::Formatter<'_>,
    wrappers: &[SingleUseWrapper],
) -> std::fmt::Result {
    f.write_str("[")?;
    for (index, wrapper) in wrappers.iter().enumerate() {
        if index > 0 {
            f.write_str(", ")?;
        }
        write!(f, "{}", wrapper.form_descriptor())?;
    }
    f.write_str("]")
}

impl std::fmt::Debug for PlatformPathsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let single_use_forms = self.unconsumed_single_use_forms();
        let secret_forms = self.unconsumed_secret_forms();
        f.debug_struct("PlatformPathsError")
            .field("disposition", &self.disposition.name())
            .field("failed_capability", &self.context.failed_capability.name())
            .field("recovery_action", &self.context.recovery_action.name())
            .field(
                "member",
                &self.context.member.map(PlatformPathsIdentifier::name),
            )
            .field(
                "principal_form",
                &self
                    .context
                    .principal_form
                    .map(PrincipalIdFormDescriptor::name),
            )
            .field(
                "store_root",
                &self.context.store_root.map(StoreRootKind::name),
            )
            .field("has_execution_key", &self.context.execution_key.is_some())
            .field("cause", &self.cause)
            .field("unconsumed_single_use_forms", &single_use_forms)
            .field("unconsumed_secret_forms", &secret_forms)
            .finish()
    }
}

impl std::fmt::Display for PlatformPathsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "platform-paths error (disposition={}, capability={}, recovery={}",
            self.disposition.name(),
            self.context.failed_capability.name(),
            self.context.recovery_action.name()
        )?;
        if let Some(member) = self.context.member {
            write!(f, ", member={}", member.name())?;
        }
        if let Some(principal_form) = self.context.principal_form {
            write!(f, ", principal_form={}", principal_form.name())?;
        }
        if let Some(store_root) = self.context.store_root {
            write!(f, ", store_root={}", store_root.name())?;
        }
        f.write_str(")")?;
        match &self.cause {
            PlatformPathsErrorCause::MemberSource(source) => {
                write!(f, "; member_source={source}")?;
            }
            PlatformPathsErrorCause::RefusalDetail(detail) => match detail {
                PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot } => {
                    write!(
                        f,
                        "; refusal=receipt_form_refusal(expected_slot={})",
                        expected_slot.name()
                    )?;
                }
                PlatformPathsRefusalDetail::UnselectedIdentifier { identifier } => {
                    write!(
                        f,
                        "; refusal=unselected_identifier(identifier={})",
                        identifier.name()
                    )?;
                }
                PlatformPathsRefusalDetail::ReplayedFailure { outcome } => {
                    write!(
                        f,
                        "; refusal=replayed_failure(fact_kind={})",
                        outcome.observation().fact_kind().name()
                    )?;
                }
                PlatformPathsRefusalDetail::LiveLeaseConflict => {
                    f.write_str("; refusal=live_lease_conflict")?;
                }
                PlatformPathsRefusalDetail::KeyPayloadMismatch => {
                    f.write_str("; refusal=key_payload_mismatch")?;
                }
                PlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput => {
                    f.write_str("; refusal=already_claimed_single_use_output")?;
                }
            },
        }
        if !self.unconsumed_single_use_inputs.is_empty() {
            f.write_str("; unconsumed_single_use_forms=")?;
            fmt_single_use_forms(f, &self.unconsumed_single_use_inputs)?;
        }
        Ok(())
    }
}

impl std::error::Error for PlatformPathsError {
    fn source(&self) -> Option<BorrowedStdError<'_>> {
        match &self.cause {
            PlatformPathsErrorCause::MemberSource(source) => Some(source.as_ref()),
            PlatformPathsErrorCause::RefusalDetail(_) => None,
        }
    }
}

impl std::fmt::Display for PlatformPathsErrorAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedIdentifierName { domain } => write!(
                f,
                "unrecognized platform-paths error {} identifier spelling",
                domain.name()
            ),
            Self::OutOfRangeWireCode { domain, wire_code } => write!(
                f,
                "out-of-range platform-paths error {} wire code: {wire_code}",
                domain.name()
            ),
        }
    }
}

impl std::error::Error for PlatformPathsErrorAdmissionError {
    fn source(&self) -> Option<BorrowedStdError<'_>> {
        None
    }
}

impl std::fmt::Debug for PlatformPathsErrorConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let single_use_forms = self.unconsumed_single_use_forms();
        f.debug_struct("PlatformPathsErrorConstructionError")
            .field("reason", &self.reason)
            .field("unconsumed_single_use_forms", &single_use_forms)
            .finish()
    }
}

impl std::fmt::Display for PlatformPathsErrorConstructionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.reason {
            PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition { disposition } => {
                write!(
                    f,
                    "cannot attach {} unconsumed single-use input(s) to non-recovery platform-paths disposition {}",
                    self.unconsumed_single_use_inputs.len(),
                    disposition.name()
                )?;
            }
            PlatformPathsErrorInvalidRecoveryReason::ReplayedFailureCarry => {
                write!(
                    f,
                    "cannot attach {} unconsumed single-use input(s) to replayed platform-paths failure",
                    self.unconsumed_single_use_inputs.len()
                )?;
            }
        }
        if !self.unconsumed_single_use_inputs.is_empty() {
            f.write_str("; unconsumed_single_use_forms=")?;
            fmt_single_use_forms(f, &self.unconsumed_single_use_inputs)?;
        }
        Ok(())
    }
}

impl std::error::Error for PlatformPathsErrorConstructionError {
    fn source(&self) -> Option<BorrowedStdError<'_>> {
        None
    }
}
