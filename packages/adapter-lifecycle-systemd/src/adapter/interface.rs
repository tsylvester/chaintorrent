//! Public constants, setup refusal error, four-slot constructor surface, and `SystemdLifecycleAdapter` type for [`super`].

use std::fmt::{Debug, Display, Formatter};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use filesystem_port::acceptance::FilesystemCompositionRefusal;
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
};
use filesystem_port::reconcile::SharedFilesystemPort;
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;

use crate::declaration::SystemdLifecycleDeclaration;
use crate::settings::SystemdLifecycleSettings;

use super::supervisor::SystemdSupervisorBackend;

/// Canonical `tracing` target used by every span and structured event emitted by [`super`] (`RO-04`, `RO-05@v2`).
pub const SYSTEMD_ADAPTER_TRACING_TARGET: &str = "adapter_lifecycle_systemd::adapter";

/// Canonical prefix framing `ServiceDeduplicationIdentity::HostResource` labels within `1..=512` bytes (`XA-03@v2`).
pub const SYSTEMD_DEDUP_LABEL_PREFIX: &str = "chaintorrent.adapter-lifecycle-systemd.v1";

/// Fixed non-secret big-endian observation-fact byte width recorded in `ObservedServiceSettlement` (`XA-03@v2`).
pub const SYSTEMD_OBSERVED_FACT_BYTE_LENGTH: usize = 13;

/// Distinct pre-use adapter setup refusal error (separate from runtime `SystemdLifecycleError` and `LifecycleError`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// // Contract: SystemdLifecycleAdapterSetupError renders secret-free Display text and returns None from Error::source on local variants.
/// // Arrange: EmptyFingerprintDigestKey and InvalidFilesystemHolderScope setup errors.
/// // Act: format both via Display and inspect std::error::Error::source.
/// // Assert: Display cites canonical scope names without secrets and source() returns None.
/// use std::error::Error;
/// use adapter_lifecycle_systemd::adapter::SystemdLifecycleAdapterSetupError;
/// use filesystem_port::declaration::FilesystemHolderScope;
///
/// // Arrange
/// let empty_key = SystemdLifecycleAdapterSetupError::EmptyFingerprintDigestKey;
/// let bad_scope = SystemdLifecycleAdapterSetupError::InvalidFilesystemHolderScope {
///     expected_scope: FilesystemHolderScope::ServiceLifecycleStore,
///     actual_scope: FilesystemHolderScope::ConfigurationStore,
/// };
///
/// // Act
/// let empty_msg = empty_key.to_string();
/// let scope_msg = bad_scope.to_string();
///
/// // Assert
/// assert!(empty_msg.contains("fingerprint"));
/// assert!(scope_msg.contains("service_lifecycle_store"));
/// assert!(scope_msg.contains("configuration_store"));
/// assert!(empty_key.source().is_none());
/// assert!(bad_scope.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemdLifecycleAdapterSetupError {
    /// Supplied `fingerprint_digest_key` contained zero bytes.
    EmptyFingerprintDigestKey,
    /// Supplied `fingerprint_digest_key` exceeded `MAX_DIGEST_KEY_BYTE_LENGTH`.
    FingerprintDigestKeyExceedsMaximum {
        /// Actual secret key byte length.
        actual_bytes: usize,
        /// Inclusive maximum allowed digest key byte length.
        max_bytes: usize,
    },
    /// Supplied `fingerprint_context` exceeded `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
    FingerprintContextExceedsMaximum {
        /// Actual public context byte length.
        actual_bytes: usize,
        /// Inclusive maximum allowed digest context byte length.
        max_bytes: usize,
    },
    /// Selected backing idempotency-store identifier was absent or miskeyed in `deps.idempotency_store.members`.
    UnregisteredIdempotencyStoreMember {
        /// Unregistered or miskeyed idempotency-store identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Backing idempotency-store composition acceptance failed, preserving the refusal unchanged via `Error::source`.
    StoreComposition(IdempotencyStoreCompositionRefusal),
    /// Supplied `filesystem_declaration.identifier()` disagreed with `filesystem_identifier`.
    FilesystemIdentifierMismatch {
        /// Expected filesystem member identifier from constructor params.
        expected: FilesystemIdentifier,
        /// Actual filesystem member identifier on `filesystem_declaration`.
        actual: FilesystemIdentifier,
    },
    /// Backing filesystem declaration was not confined to `FilesystemHolderScope::ServiceLifecycleStore`.
    InvalidFilesystemHolderScope {
        /// Required least-authority holder scope (`ServiceLifecycleStore`).
        expected_scope: FilesystemHolderScope,
        /// Actual holder scope declared on the backing filesystem member.
        actual_scope: FilesystemHolderScope,
    },
    /// Backing filesystem declaration omitted a required lifecycle filesystem operation.
    MissingRequiredFilesystemCapability {
        /// Required filesystem operation omitted from `admitted_operations`.
        operation_kind: FilesystemOperationKind,
    },
    /// Backing filesystem stage-template acceptance failed, preserving the refusal unchanged via `Error::source`.
    FilesystemComposition(FilesystemCompositionRefusal),
}

impl Display for SystemdLifecycleAdapterSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyFingerprintDigestKey => {
                f.write_str("systemd lifecycle adapter fingerprint digest key must not be empty")
            }
            Self::FingerprintDigestKeyExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "systemd lifecycle adapter fingerprint digest key length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::FingerprintContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "systemd lifecycle adapter fingerprint context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::UnregisteredIdempotencyStoreMember { identifier } => write!(
                f,
                "systemd lifecycle adapter backing idempotency store member '{}' is not registered",
                identifier.name()
            ),
            Self::StoreComposition(refusal) => write!(
                f,
                "systemd lifecycle adapter backing idempotency store composition refused: {refusal}"
            ),
            Self::FilesystemIdentifierMismatch { expected, actual } => write!(
                f,
                "systemd lifecycle adapter filesystem identifier mismatch: expected '{}', got '{}'",
                expected.name(),
                actual.name()
            ),
            Self::InvalidFilesystemHolderScope {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "systemd lifecycle adapter filesystem holder scope mismatch: expected '{}', got '{}'",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::MissingRequiredFilesystemCapability { operation_kind } => write!(
                f,
                "systemd lifecycle adapter backing filesystem member missing required operation '{}'",
                operation_kind.name()
            ),
            Self::FilesystemComposition(refusal) => write!(
                f,
                "systemd lifecycle adapter backing filesystem composition refused: {refusal}"
            ),
        }
    }
}

impl std::error::Error for SystemdLifecycleAdapterSetupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::StoreComposition(refusal) => Some(refusal),
            Self::FilesystemComposition(refusal) => Some(refusal),
            Self::EmptyFingerprintDigestKey
            | Self::FingerprintDigestKeyExceedsMaximum { .. }
            | Self::FingerprintContextExceedsMaximum { .. }
            | Self::UnregisteredIdempotencyStoreMember { .. }
            | Self::FilesystemIdentifierMismatch { .. }
            | Self::InvalidFilesystemHolderScope { .. }
            | Self::MissingRequiredFilesystemCapability { .. } => None,
        }
    }
}

/// Collaborator dependency bundle pairing holder-scoped `IdempotencyStoreCallDeps` with `SharedFilesystemPort`.
#[derive(Clone)]
pub struct ConstructSystemdLifecycleAdapterDeps {
    /// Holder-scoped registered `idempotency-store-port` member table.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Holder-scoped `ServiceLifecycleStore` `SharedFilesystemPort` handle.
    pub filesystem_port: SharedFilesystemPort,
}

impl Debug for ConstructSystemdLifecycleAdapterDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConstructSystemdLifecycleAdapterDeps")
            .field("idempotency_store", &self.idempotency_store)
            .field(
                "filesystem_port",
                &"SharedFilesystemPort(Arc<dyn IFilesystemPort>)",
            )
            .finish()
    }
}

/// Validated settings, idempotency-store call params, and backing filesystem declaration passed to [`super::construct_systemd_lifecycle_adapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstructSystemdLifecycleAdapterParams {
    /// Validated Linux `systemd` lifecycle settings from [`crate::settings`].
    pub settings: SystemdLifecycleSettings,
    /// Holder-scoped `idempotency-store-port` member identifier and plan parameters.
    pub store_call_params: IdempotencyStoreCallParams,
    /// Selected backing `filesystem-port` member identifier.
    pub filesystem_identifier: FilesystemIdentifier,
    /// Pre-fold `ServiceLifecycleStore` `FilesystemDeclaration` matching `filesystem_identifier`.
    pub filesystem_declaration: FilesystemDeclaration,
}

/// Secret-keyed `KMAC256` fingerprinting material passed to [`super::construct_systemd_lifecycle_adapter`].
#[derive(Clone)]
pub struct ConstructSystemdLifecycleAdapterPayload {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` product fingerprinting without exposing raw bytes.
    pub fingerprint_secret: SecretWrapper,
    /// Zeroize-on-drop `KMAC256` PRF digest key wrapper (`1..=MAX_DIGEST_KEY_BYTE_LENGTH` bytes).
    pub fingerprint_digest_key: SecretWrapper,
    /// Public transcript context bytes (`0..=MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES` bytes).
    pub fingerprint_context: Vec<u8>,
}

impl Debug for ConstructSystemdLifecycleAdapterPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConstructSystemdLifecycleAdapterPayload")
            .field("fingerprint_secret", &self.fingerprint_secret)
            .field("fingerprint_digest_key", &self.fingerprint_digest_key)
            .field(
                "fingerprint_context_byte_length",
                &self.fingerprint_context.len(),
            )
            .finish()
    }
}

/// Direct two-arm return alias for [`super::construct_systemd_lifecycle_adapter`].
pub type SystemdLifecycleAdapterReturn =
    Result<SystemdLifecycleAdapter, SystemdLifecycleAdapterSetupError>;

/// Standalone four-slot constructor function-pointer alias implemented by [`super::construct_systemd_lifecycle_adapter`].
pub type ConstructSystemdLifecycleAdapterFn = fn(
    &ConstructSystemdLifecycleAdapterDeps,
    ConstructSystemdLifecycleAdapterParams,
    ConstructSystemdLifecycleAdapterPayload,
) -> SystemdLifecycleAdapterReturn;

/// Concrete Linux `systemd` `ILifecyclePort` process-boundary adapter (`Send + Sync + 'static`, metadata-only `Debug`, zero `Default`, `SI-06@v2`, `IC-03@v2`, `XA-03@v2`, `XA-04`).
pub struct SystemdLifecycleAdapter {
    pub(super) settings: SystemdLifecycleSettings,
    pub(super) declaration: SystemdLifecycleDeclaration,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_call_params: IdempotencyStoreCallParams,
    pub(super) filesystem_identifier: FilesystemIdentifier,
    pub(super) filesystem_declaration: FilesystemDeclaration,
    pub(super) filesystem_port: SharedFilesystemPort,
    pub(super) fingerprint_secret: SecretWrapper,
    pub(super) fingerprint_digest_key: SecretWrapper,
    pub(super) fingerprint_context: Vec<u8>,
    pub(super) supervisor: Arc<dyn SystemdSupervisorBackend>,
}

impl Debug for SystemdLifecycleAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemdLifecycleAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .finish()
    }
}
