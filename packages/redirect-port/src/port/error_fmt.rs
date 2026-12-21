//! Secret-free, form-descriptor-only [`Debug`], [`Display`], and [`Error`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::RedirectPortAdmissionError;
use super::interface_port::{RedirectPortPreEffectErrorParams, RedirectPortValidationError};

impl Display for RedirectPortAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized redirect port {} identifier name {unrecognized_name:?}",
                domain.name()
            ),
            Self::OutOfRangeIdentifierTag { domain, tag } => write!(
                f,
                "out-of-range redirect port {} identifier tag {tag}",
                domain.name()
            ),
        }
    }
}

impl Error for RedirectPortAdmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for RedirectPortValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReclaimedLeaseRequiresResumeByKey { fencing_token } => write!(
                f,
                "reclaimed lease fencing_token {} requires resume_by_key invocation envelope",
                fencing_token.sequence()
            ),
            Self::DisallowedObserveExecutionScope {
                operation,
                scope_kind,
            } => write!(
                f,
                "redirect observe operation {} disallows execution scope {}",
                operation.name(),
                scope_kind.name()
            ),
            Self::ScopeDisagreesWithPlan {
                plan_scope,
                form_scope,
            } => write!(
                f,
                "redirect expected_active_scope_form scope {} disagrees with plan scope {}",
                form_scope.name(),
                plan_scope.name()
            ),
            Self::BackupPolicyDisagreesWithPlan {
                plan_policy,
                form_policy,
            } => write!(
                f,
                "redirect expected_active_scope_form backup_policy {} disagrees with plan backup_policy {}",
                form_policy.name(),
                plan_policy.name()
            ),
            Self::UnexpectedPriorSnapshotForApply => {
                f.write_str("redirect operation backup_and_apply forbids a prior backup snapshot")
            }
            Self::MissingPriorSnapshotForTransition { operation } => write!(
                f,
                "redirect transition operation {} requires a prior backup snapshot",
                operation.name()
            ),
            Self::InvalidPriorSnapshotLifecycle {
                operation,
                lifecycle_state,
            } => write!(
                f,
                "redirect transition operation {} disallows prior snapshot lifecycle_state {}",
                operation.name(),
                lifecycle_state.name()
            ),
            Self::DeclarationReceipt {
                expected_slot,
                source,
            } => write!(
                f,
                "redirect port receipt validation failed for slot {}: {source}",
                expected_slot.name()
            ),
        }
    }
}

impl Error for RedirectPortValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeclarationReceipt { source, .. } => Some(source.as_ref()),
            Self::ReclaimedLeaseRequiresResumeByKey { .. }
            | Self::DisallowedObserveExecutionScope { .. }
            | Self::ScopeDisagreesWithPlan { .. }
            | Self::BackupPolicyDisagreesWithPlan { .. }
            | Self::UnexpectedPriorSnapshotForApply
            | Self::MissingPriorSnapshotForTransition { .. }
            | Self::InvalidPriorSnapshotLifecycle { .. } => None,
        }
    }
}

impl Debug for RedirectPortPreEffectErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectPortPreEffectErrorParams")
            .field("disposition", &self.disposition.name())
            .field(
                "unconsumed_single_use_form",
                &self
                    .unconsumed_single_use
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}
