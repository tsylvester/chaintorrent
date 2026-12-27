//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    NpmRedirectError, NpmRedirectErrorDetail, NpmRedirectErrorValidationError,
    NpmRedirectLocalDetail,
};

impl Display for NpmRedirectLocalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NpmrcParseFailed {
                issue,
                line_number,
                byte_count,
            } => write!(
                f,
                "npmrc_parse_failed(issue={}, line_number={line_number:?}, byte_count={byte_count:?})",
                issue.name()
            ),
            Self::NpmrcWriteFailed { issue } => {
                write!(f, "npmrc_write_failed(issue={})", issue.name())
            }
            Self::TargetOutsideConfinedRoot { target_binding } => write!(
                f,
                "target_outside_confined_root(target_binding={})",
                target_binding.name()
            ),
            Self::SettingsBoundRefused {
                scope,
                target_binding,
                backup_policy,
            } => write!(
                f,
                "settings_bound_refused(scope={}, target_binding={}, backup_policy={})",
                scope.name(),
                target_binding.name(),
                backup_policy.name()
            ),
            Self::ConfigDriftDetected {
                backup_policy,
                operation,
            } => write!(
                f,
                "config_drift_detected(backup_policy={}, operation={})",
                backup_policy.name(),
                operation.name()
            ),
            Self::BackupSnapshotUnavailable { operation } => write!(
                f,
                "backup_snapshot_unavailable(operation={})",
                operation.name()
            ),
            Self::RedirectDeclaration(err) => write!(f, "redirect_declaration({err})"),
        }
    }
}

impl Display for NpmRedirectErrorDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NpmrcParseFailed {
                issue,
                line_number,
                byte_count,
            } => write!(
                f,
                "npmrc_parse_failed(issue={}, line_number={line_number:?}, byte_count={byte_count:?})",
                issue.name()
            ),
            Self::NpmrcWriteFailed { issue } => {
                write!(f, "npmrc_write_failed(issue={})", issue.name())
            }
            Self::TargetOutsideConfinedRoot { target_binding } => write!(
                f,
                "target_outside_confined_root(target_binding={})",
                target_binding.name()
            ),
            Self::SettingsBoundRefused {
                scope,
                target_binding,
                backup_policy,
            } => write!(
                f,
                "settings_bound_refused(scope={}, target_binding={}, backup_policy={})",
                scope.name(),
                target_binding.name(),
                backup_policy.name()
            ),
            Self::ConfigDriftDetected {
                backup_policy,
                operation,
            } => write!(
                f,
                "config_drift_detected(backup_policy={}, operation={})",
                backup_policy.name(),
                operation.name()
            ),
            Self::BackupSnapshotUnavailable { operation } => write!(
                f,
                "backup_snapshot_unavailable(operation={})",
                operation.name()
            ),
            Self::RedirectDeclaration(err) => write!(f, "redirect_declaration({err})"),
            Self::SingleUseNonceCommit { reason } => {
                write!(f, "single_use_nonce_commit({reason})")
            }
            Self::Filesystem(err) => write!(f, "filesystem({err})"),
            Self::IdempotencyStore(err) => write!(f, "idempotency_store({err})"),
        }
    }
}

impl Debug for NpmRedirectError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NpmRedirectError")
            .field("operation", &self.operation)
            .field("scope", &self.scope)
            .field("execution_scope", &self.execution_scope)
            .field("disposition", &self.disposition)
            .field("category", &self.category())
            .field("recovery_action", &self.recovery_action())
            .field("detail", &self.detail)
            .field(
                "unconsumed_presence_nonce_form",
                &self.unconsumed_presence_nonce_form(),
            )
            .finish()
    }
}

impl Display for NpmRedirectError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let scope_name = self.scope.map_or("none", |scope| scope.name());
        let exec_scope_name = self
            .execution_scope
            .map_or("none", |exec_scope| exec_scope.name());
        write!(
            f,
            "npm redirect error (category={}, recovery_action={}, operation={}, scope={scope_name}, execution_scope={exec_scope_name}, disposition={}, unconsumed_presence_nonce_form={:?}): {}",
            self.category().name(),
            self.recovery_action().name(),
            self.operation.name(),
            self.disposition.name(),
            self.unconsumed_presence_nonce_form(),
            self.detail
        )
    }
}

impl Error for NpmRedirectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.detail {
            NpmRedirectErrorDetail::RedirectDeclaration(err) => Some(err),
            NpmRedirectErrorDetail::SingleUseNonceCommit { reason } => Some(reason),
            NpmRedirectErrorDetail::Filesystem(err) => Some(err.as_ref()),
            NpmRedirectErrorDetail::IdempotencyStore(err) => Some(err.as_ref()),
            NpmRedirectErrorDetail::NpmrcParseFailed { .. }
            | NpmRedirectErrorDetail::NpmrcWriteFailed { .. }
            | NpmRedirectErrorDetail::TargetOutsideConfinedRoot { .. }
            | NpmRedirectErrorDetail::SettingsBoundRefused { .. }
            | NpmRedirectErrorDetail::ConfigDriftDetected { .. }
            | NpmRedirectErrorDetail::BackupSnapshotUnavailable { .. } => None,
        }
    }
}

impl Debug for NpmRedirectErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostCustodyCarriesPresenceNonce {
                disposition,
                unconsumed_presence_nonce,
            } => f
                .debug_struct("PostCustodyCarriesPresenceNonce")
                .field("disposition", disposition)
                .field(
                    "unconsumed_presence_nonce_form",
                    &unconsumed_presence_nonce.form_descriptor(),
                )
                .finish(),
            Self::InnerDispositionMismatch {
                expected_disposition,
                actual_disposition,
                unconsumed_presence_nonce,
            } => f
                .debug_struct("InnerDispositionMismatch")
                .field("expected_disposition", expected_disposition)
                .field("actual_disposition", actual_disposition)
                .field(
                    "unconsumed_presence_nonce_form",
                    &unconsumed_presence_nonce
                        .as_ref()
                        .map(|nonce| nonce.form_descriptor()),
                )
                .finish(),
        }
    }
}

impl Display for NpmRedirectErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostCustodyCarriesPresenceNonce {
                disposition,
                unconsumed_presence_nonce,
            } => write!(
                f,
                "post-custody disposition {} forbids unconsumed presence nonce ({:?})",
                disposition.name(),
                unconsumed_presence_nonce.form_descriptor()
            ),
            Self::InnerDispositionMismatch {
                expected_disposition,
                actual_disposition,
                unconsumed_presence_nonce,
            } => write!(
                f,
                "inner port disposition mismatch (expected={}, actual={}, unconsumed_presence_nonce_form={:?})",
                expected_disposition.name(),
                actual_disposition.name(),
                unconsumed_presence_nonce
                    .as_ref()
                    .map(|nonce| nonce.form_descriptor())
            ),
        }
    }
}

impl Error for NpmRedirectErrorValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
