//! Secret-free `Debug`, `Display`, `Error::source`, and `MacosKeychainSimulatedFault` implementations for [`super`].

use std::fmt;

#[cfg(any(test, feature = "test-support"))]
use super::interface::MacosKeychainSimulatedFault;
use super::interface::{
    MacosKeychainAdapter, MacosKeychainAdapterConstructorParams, MacosKeychainAdapterDeps,
    MacosKeychainAdapterSetupError,
};

impl fmt::Debug for MacosKeychainAdapterDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacosKeychainAdapterDeps")
            .field("idempotency_store_deps", &self.idempotency_store_deps)
            .finish()
    }
}

impl fmt::Debug for MacosKeychainAdapterConstructorParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacosKeychainAdapterConstructorParams")
            .field("deps", &self.deps)
            .field("params", &self.params)
            .finish()
    }
}

impl fmt::Debug for MacosKeychainAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacosKeychainAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("idempotency_store_params", &self.idempotency_store_params)
            .field("outcome_record_version", &self.outcome_record_version)
            .finish()
    }
}

impl fmt::Display for MacosKeychainAdapterSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMemberIdentifier { actual_identifier } => write!(
                f,
                "macOS Keychain adapter setup refused unexpected member identifier {}",
                actual_identifier.name()
            ),
            Self::KeystoreNamespaceMismatch => f.write_str(
                "macOS Keychain adapter setup refused mismatched keystore namespace between settings and declaration",
            ),
            Self::AuthorizedPrincipalsExceedSettingsMaximum {
                actual_count,
                configured_max_count,
            } => write!(
                f,
                "macOS Keychain adapter setup refused {actual_count} authorized principals exceeding configured maximum {configured_max_count}"
            ),
            Self::UnsupportedOutcomeRecordVersion { record_version } => write!(
                f,
                "macOS Keychain adapter setup refused unsupported outcome record version {}",
                record_version.name()
            ),
            Self::MissingIdempotencyStoreMember { identifier } => write!(
                f,
                "macOS Keychain adapter setup refused missing idempotency store member {}",
                identifier.name()
            ),
            Self::IdempotencyStoreIdentifierMismatch {
                requested_identifier,
                declared_identifier,
            } => write!(
                f,
                "macOS Keychain adapter setup refused idempotency store identifier mismatch: requested {} but declared {}",
                requested_identifier.name(),
                declared_identifier.name()
            ),
            Self::MissingRequiredIdempotencyStoreTable { missing_table } => write!(
                f,
                "macOS Keychain adapter setup refused missing required idempotency store table {}",
                missing_table.name()
            ),
            Self::MissingRequiredIdempotencyStoreOperation { missing_operation } => write!(
                f,
                "macOS Keychain adapter setup refused missing required idempotency store operation {}",
                missing_operation.name()
            ),
            Self::IdempotencyStoreAcceptance(inner) => write!(
                f,
                "macOS Keychain adapter setup refused by idempotency store acceptance: {inner}"
            ),
        }
    }
}

impl std::error::Error for MacosKeychainAdapterSetupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IdempotencyStoreAcceptance(inner) => Some(inner.as_ref()),
            Self::UnexpectedMemberIdentifier { .. }
            | Self::KeystoreNamespaceMismatch
            | Self::AuthorizedPrincipalsExceedSettingsMaximum { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::MissingIdempotencyStoreMember { .. }
            | Self::IdempotencyStoreIdentifierMismatch { .. }
            | Self::MissingRequiredIdempotencyStoreTable { .. }
            | Self::MissingRequiredIdempotencyStoreOperation { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl MacosKeychainSimulatedFault {
    /// All closed fault variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 8] = [
        Self::None,
        Self::KeychainLocked,
        Self::AccessDenied,
        Self::CorruptItem,
        Self::DeadlineExceeded,
        Self::BackendUnavailable,
        Self::SystemCallFailed,
        Self::InterruptedAfterMutation,
    ];

    /// Canonical lowercase snake-case diagnostic spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::KeychainLocked => "keychain_locked",
            Self::AccessDenied => "access_denied",
            Self::CorruptItem => "corrupt_item",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::BackendUnavailable => "backend_unavailable",
            Self::SystemCallFailed => "system_call_failed",
            Self::InterruptedAfterMutation => "interrupted_after_mutation",
        }
    }

    /// Distinct nonzero discriminant tag (`1_u8..=8_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::None => 1_u8,
            Self::KeychainLocked => 2_u8,
            Self::AccessDenied => 3_u8,
            Self::CorruptItem => 4_u8,
            Self::DeadlineExceeded => 5_u8,
            Self::BackendUnavailable => 6_u8,
            Self::SystemCallFailed => 7_u8,
            Self::InterruptedAfterMutation => 8_u8,
        }
    }
}
