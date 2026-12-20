//! Member-identifier projection, secret-free `std::fmt::Display`, and `std::error::Error` implementations for [`CredentialStoreCompositionRefusal`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use crate::declaration::CredentialStoreIdentifier;

use super::interface::CredentialStoreCompositionRefusal;

impl CredentialStoreCompositionRefusal {
    /// Returns the refusing operating-system keystore member's [`CredentialStoreIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> CredentialStoreIdentifier {
        match self {
            Self::UnsupportedOperation { identifier, .. }
            | Self::MissingRequiredSlotRelation { identifier, .. }
            | Self::IncompatibleExecutionScope { identifier, .. }
            | Self::MissingCompensableSagaWiring { identifier, .. }
            | Self::UnadmittedCrashRepetition { identifier, .. }
            | Self::UnacceptedHolderPrincipalForm { identifier, .. }
            | Self::UnauthorizedHolderPrincipal { identifier, .. }
            | Self::HolderPrincipalFormMismatch { identifier, .. }
            | Self::UnsupportedWrappingKeyWidth { identifier, .. }
            | Self::MissingSingleUseWrappingKeySlot { identifier, .. }
            | Self::UnexpectedSingleUseWrappingKeySlot { identifier, .. }
            | Self::Declaration { identifier, .. }
            | Self::WrappingKeyWidthMismatch { identifier, .. } => *identifier,
        }
    }
}

impl Display for CredentialStoreCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedOperation {
                identifier,
                operation_kind,
            } => write!(
                f,
                "credential store {} does not support operation {}",
                identifier.name(),
                operation_kind.name()
            ),
            Self::MissingRequiredSlotRelation {
                identifier,
                operation_kind,
                missing_relation,
            } => write!(
                f,
                "credential store {} declaration omits required slot relation {} for operation {}",
                identifier.name(),
                missing_relation.name(),
                operation_kind.name()
            ),
            Self::IncompatibleExecutionScope {
                identifier,
                operation_kind,
                execution_scope,
            } => write!(
                f,
                "credential store {} operation {} does not admit execution scope {}",
                identifier.name(),
                operation_kind.name(),
                execution_scope.name()
            ),
            Self::MissingCompensableSagaWiring {
                identifier,
                operation_kind,
                finality_mode,
            } => write!(
                f,
                "credential store {} {} operation {} requires saga finalizer and compensation wiring",
                identifier.name(),
                finality_mode.name(),
                operation_kind.name()
            ),
            Self::UnadmittedCrashRepetition {
                identifier,
                operation_kind,
                crash_repetition_policy,
            } => write!(
                f,
                "credential store {} operation {} with crash repetition policy {} requires plan crash-repetition admission",
                identifier.name(),
                operation_kind.name(),
                crash_repetition_policy.name()
            ),
            Self::UnacceptedHolderPrincipalForm {
                identifier,
                holder_principal_form,
            } => write!(
                f,
                "credential store {} holder scope does not accept holder principal form {}",
                identifier.name(),
                holder_principal_form.name()
            ),
            Self::UnauthorizedHolderPrincipal {
                identifier,
                holder_principal,
            } => write!(
                f,
                "credential store {} holder scope does not authorize holder principal with form {}",
                identifier.name(),
                holder_principal.form_descriptor().name()
            ),
            Self::HolderPrincipalFormMismatch {
                identifier,
                expected_form,
                received_form,
            } => write!(
                f,
                "credential store {} holder principal form {} disagrees with expected form {}",
                identifier.name(),
                received_form.name(),
                expected_form.name()
            ),
            Self::UnsupportedWrappingKeyWidth {
                identifier,
                expected_width,
            } => write!(
                f,
                "credential store {} does not accept wrapping-key width {}",
                identifier.name(),
                expected_width.name()
            ),
            Self::MissingSingleUseWrappingKeySlot {
                identifier,
                operation_kind,
            } => write!(
                f,
                "credential store {} operation {} requires a single_use_wrapping_key input slot",
                identifier.name(),
                operation_kind.name()
            ),
            Self::UnexpectedSingleUseWrappingKeySlot {
                identifier,
                operation_kind,
                unexpected_form,
            } => write!(
                f,
                "credential store {} operation {} does not accept single_use_wrapping_key input form {unexpected_form}",
                identifier.name(),
                operation_kind.name()
            ),
            Self::Declaration { identifier, source } => write!(
                f,
                "credential store {} refused single_use_wrapping_key form: {source}",
                identifier.name()
            ),
            Self::WrappingKeyWidthMismatch {
                identifier,
                expected_width,
                received_width,
            } => write!(
                f,
                "credential store {} single_use_wrapping_key width {} disagrees with expected width {}",
                identifier.name(),
                received_width.name(),
                expected_width.name()
            ),
        }
    }
}

impl Error for CredentialStoreCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration { source, .. } => Some(source),
            Self::UnsupportedOperation { .. }
            | Self::MissingRequiredSlotRelation { .. }
            | Self::IncompatibleExecutionScope { .. }
            | Self::MissingCompensableSagaWiring { .. }
            | Self::UnadmittedCrashRepetition { .. }
            | Self::UnacceptedHolderPrincipalForm { .. }
            | Self::UnauthorizedHolderPrincipal { .. }
            | Self::HolderPrincipalFormMismatch { .. }
            | Self::UnsupportedWrappingKeyWidth { .. }
            | Self::MissingSingleUseWrappingKeySlot { .. }
            | Self::UnexpectedSingleUseWrappingKeySlot { .. }
            | Self::WrappingKeyWidthMismatch { .. } => None,
        }
    }
}
