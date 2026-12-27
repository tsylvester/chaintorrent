//! Secret-free [`std::fmt::Debug`], [`std::fmt::Display`], and [`std::error::Error`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    LinuxSecretServiceAdapter, LinuxSecretServiceAdapterConstructorParams,
    LinuxSecretServiceAdapterControlError, LinuxSecretServiceAdapterSetupError,
};

impl Display for LinuxSecretServiceAdapterSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeclarationMemberIdentifierMismatch {
                declared_identifier,
            } => write!(
                f,
                "declaration member identifier {} does not match linux_secret_service",
                declared_identifier.name()
            ),
            Self::DeclarationNamespaceMismatch => f.write_str(
                "declaration holder_scope keystore_namespace disagrees with settings keystore_namespace",
            ),
            Self::DeclarationWidthsMismatch => f.write_str(
                "declaration accepted_wrapping_key_widths disagrees with settings accepted_wrapping_key_widths",
            ),
            Self::DeclarationPrincipalsExceedSettingsLimit {
                actual_count,
                settings_max_principals,
            } => write!(
                f,
                "declaration authorized_principals count {actual_count} exceeds settings max_authorized_principals {settings_max_principals}"
            ),
            Self::UnsupportedOutcomeRecordVersion { record_version } => write!(
                f,
                "outcome_record_version {} is not supported by declaration",
                record_version.name()
            ),
            Self::IdempotencyStoreMemberMissing { identifier } => write!(
                f,
                "idempotency store member {} is missing from idempotency_store_deps",
                identifier.name()
            ),
            Self::IdempotencyStoreIdentifierMismatch {
                requested_identifier,
                declared_identifier,
            } => write!(
                f,
                "idempotency store member mismatch: requested {} but registered declaration reports {}",
                requested_identifier.name(),
                declared_identifier.name()
            ),
            Self::MissingRequiredIdempotencyStoreOperation { missing_operation } => write!(
                f,
                "idempotency store plan_params omits required operation {}",
                missing_operation.name()
            ),
            Self::IdempotencyStoreAcceptance(refusal) => {
                write!(f, "idempotency store acceptance refused: {refusal}")
            }
        }
    }
}

impl Error for LinuxSecretServiceAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStoreAcceptance(refusal) => Some(refusal.as_ref()),
            Self::DeclarationMemberIdentifierMismatch { .. }
            | Self::DeclarationNamespaceMismatch
            | Self::DeclarationWidthsMismatch
            | Self::DeclarationPrincipalsExceedSettingsLimit { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::IdempotencyStoreMemberMissing { .. }
            | Self::IdempotencyStoreIdentifierMismatch { .. }
            | Self::MissingRequiredIdempotencyStoreOperation { .. } => None,
        }
    }
}

impl Display for LinuxSecretServiceAdapterControlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::NamespaceMismatch => {
                f.write_str("holder-scoping cannot alter keystore_namespace")
            }
            Self::HolderScopeWideningForbidden {
                unauthorized_principal_count,
            } => write!(
                f,
                "holder-scoping forbids widening authorized principals ({unauthorized_principal_count} unauthorized)"
            ),
        }
    }
}

impl Error for LinuxSecretServiceAdapterControlError {}

impl Debug for LinuxSecretServiceAdapterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxSecretServiceAdapterConstructorParams")
            .field("member_identifier", &self.declaration.identifier().name())
            .field("backend_mode", &self.settings.backend_mode().name())
            .field("keystore_namespace", &self.settings.keystore_namespace())
            .field("collection_label", &self.settings.collection_label())
            .field(
                "authorized_principal_count",
                &self
                    .declaration
                    .holder_scope()
                    .authorized_principals()
                    .len(),
            )
            .field(
                "idempotency_store_identifier",
                &self.idempotency_store_params.identifier.name(),
            )
            .field(
                "outcome_record_version",
                &self.outcome_record_version.name(),
            )
            .finish()
    }
}

impl Debug for LinuxSecretServiceAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxSecretServiceAdapter")
            .field("member_identifier", &self.declaration.identifier().name())
            .field("backend_mode", &self.settings.backend_mode().name())
            .field("keystore_namespace", &self.settings.keystore_namespace())
            .field("collection_label", &self.settings.collection_label())
            .field(
                "authorized_principal_count",
                &self
                    .declaration
                    .holder_scope()
                    .authorized_principals()
                    .len(),
            )
            .field(
                "idempotency_store_identifier",
                &self.idempotency_store_params.identifier.name(),
            )
            .field(
                "outcome_record_version",
                &self.outcome_record_version.name(),
            )
            .finish()
    }
}
