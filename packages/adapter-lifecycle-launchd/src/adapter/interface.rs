//! Public constants, collaborator and constructor parameter structs, setup error, adapter handle, and four-slot factory aliases for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use filesystem_port::acceptance::FilesystemCompositionRefusal;
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, FilesystemIdentifier,
};
use filesystem_port::port::IFilesystemPort;
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{IdempotencyNamespace, IdempotencyStoreIdentifier};
use lifecycle_port::declaration::LifecycleCommandProduct;

use crate::declaration::LaunchdLifecycleDeclaration;
use crate::settings::LaunchdLifecycleSettings;

use super::supervisor::{AdapterClock, LaunchctlSupervisor};

/// Canonical `tracing` target for `adapter-lifecycle-launchd/adapter` spans, structured outcome events, and deadline/retry/lease setting events.
pub const LAUNCHD_ADAPTER_TRACING_TARGET: &str = "adapter_lifecycle_launchd::adapter";

/// Canonical deduplication prefix framing `ServiceDeduplicationIdentity::HostResource` labels strictly within `1..=MAX_LOCAL_DEDUPLICATION_LABEL_BYTES`.
pub const LAUNCHD_DEDUP_LABEL_PREFIX: &str = "chaintorrent.adapter-lifecycle-launchd.unit.v1";

/// Deterministic filename suffix appended to composed `<label_namespace>.<unit_name>` property-list entries beneath `plist_root`.
pub const LAUNCHD_PLIST_FILE_SUFFIX: &str = ".plist";

/// Deterministic filename suffix appended to composed `<label_namespace>.<unit_name>` single-instance lock entries beneath `lock_root`.
pub const LAUNCHD_LOCK_FILE_SUFFIX: &str = ".lock";

/// Secret-keyed `KMAC256` input-fingerprint configuration for [`LaunchdLifecycleAdapter`].
#[derive(Clone)]
pub struct LaunchdAdapterFingerprintConfig {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` fingerprinting without exposing raw secret bytes.
    pub secret: SecretWrapper,
    /// Zeroize-on-drop `KMAC256` PRF key wrapper validated against `MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: SecretWrapper,
    /// Public transcript context bytes validated against `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
    pub context: Vec<u8>,
}

impl Debug for LaunchdAdapterFingerprintConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdAdapterFingerprintConfig")
            .field("secret", &self.secret)
            .field("digest_key", &self.digest_key)
            .field("context_byte_length", &self.context.len())
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LaunchdAdapterFingerprintConfig {
    fn eq(&self, other: &Self) -> bool {
        self.secret == other.secret
            && self.digest_key == other.digest_key
            && self.context == other.context
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LaunchdAdapterFingerprintConfig {}

/// Move-only holder-scoped `filesystem-port` collaborator paired with its declaration and stage bounds.
pub struct LaunchdFilesystemCollaborator {
    /// Selected `filesystem-port` member identifier matching `declaration.identifier()`.
    pub identifier: FilesystemIdentifier,
    /// Pre-fold `filesystem-port` capability and ceiling declaration.
    pub declaration: FilesystemDeclaration,
    /// Uniquely owned dynamically dispatchable `IFilesystemPort` handle.
    pub port: Box<dyn IFilesystemPort>,
    /// Least-authority holder scope confining plist and lock file entries.
    pub holder_scope: FilesystemHolderScope,
    /// Maximum single-operation I/O byte ceiling admitted for plist and lock file operations.
    pub max_io_bytes: u64,
    /// Maximum single-operation filesystem deadline in milliseconds.
    pub call_deadline_millis: u64,
}

impl Debug for LaunchdFilesystemCollaborator {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdFilesystemCollaborator")
            .field("identifier", &self.identifier)
            .field("declaration", &self.declaration)
            .field("holder_scope", &self.holder_scope)
            .field("max_io_bytes", &self.max_io_bytes)
            .field("call_deadline_millis", &self.call_deadline_millis)
            .finish()
    }
}

/// Holder-scoped `idempotency-store-port` collaborator handle and call parameters.
#[derive(Clone, Debug)]
pub struct LaunchdIdempotencyStoreCollaborator {
    /// Registered durable `idempotency-store-port` member table.
    pub deps: IdempotencyStoreCallDeps,
    /// Holder-scoped `idempotency-store-port` member identifier and plan parameters.
    pub call_params: IdempotencyStoreCallParams,
}

/// Move-only constructor parameters validated by [`LaunchdLifecycleAdapter::try_new`] and [`super::construct_launchd_adapter`].
pub struct LaunchdLifecycleAdapterConstructorParams {
    /// Validated macOS `launchd` settings from [`crate::settings`].
    pub settings: LaunchdLifecycleSettings,
    /// Holder-scoped `filesystem-port` collaborator for plist and lock file persistence.
    pub filesystem: LaunchdFilesystemCollaborator,
    /// Holder-scoped `idempotency-store-port` collaborator for durable lease and settlement custody.
    pub idempotency_store: LaunchdIdempotencyStoreCollaborator,
    /// Secret-keyed `KMAC256` input-fingerprint configuration.
    pub fingerprint_config: LaunchdAdapterFingerprintConfig,
    /// Enclosing `IdempotencyScopeKind::SagaRun` run key linked to durable store records.
    pub run_key: StageIdempotencyKey,
}

impl Debug for LaunchdLifecycleAdapterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdLifecycleAdapterConstructorParams")
            .field("settings", &self.settings)
            .field("filesystem", &self.filesystem)
            .field("idempotency_store", &self.idempotency_store)
            .field("fingerprint_config", &self.fingerprint_config)
            .field("run_key_scope", &self.run_key.scope_kind())
            .finish()
    }
}

/// Secret-free uniquely owned thread-safe construction refusal returned by [`LaunchdLifecycleAdapter::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchdAdapterSetupError {
    /// Enclosing `run_key` did not carry `IdempotencyScopeKind::SagaRun`.
    RunKeyScopeNotSagaRun {
        /// Actual non-`SagaRun` scope carried by `params.run_key`.
        actual_scope: IdempotencyScopeKind,
    },
    /// Fingerprint `digest_key` byte length exceeded `MAX_DIGEST_KEY_BYTE_LENGTH`.
    FingerprintDigestKeyExceedsMaximum {
        /// Actual `digest_key` byte length.
        actual_byte_length: usize,
        /// Inclusive maximum `MAX_DIGEST_KEY_BYTE_LENGTH`.
        max_byte_length: usize,
    },
    /// Fingerprint public `context` byte length exceeded `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Actual public `context` byte length.
        actual_byte_length: usize,
        /// Inclusive maximum `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
        max_byte_length: usize,
    },
    /// Selected `idempotency-store-port` identifier was absent from `deps.members` or miskeyed against `declaration.identifier()`.
    UnregisteredIdempotencyStoreMember {
        /// Requested `idempotency-store-port` member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Holder `idempotency-store-port` plan failed pre-fold `accept_idempotency_store_forms` admission.
    StoreComposition(IdempotencyStoreCompositionRefusal),
    /// `filesystem.declaration.identifier()` disagreed with `filesystem.identifier`.
    FilesystemIdentifierMismatch {
        /// Expected `filesystem.identifier`.
        expected: FilesystemIdentifier,
        /// Actual `filesystem.declaration.identifier()`.
        actual: FilesystemIdentifier,
    },
    /// Holder `filesystem-port` collaborator failed pre-fold `accept_filesystem_stage` admission.
    FilesystemComposition(FilesystemCompositionRefusal),
}

impl Display for LaunchdAdapterSetupError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RunKeyScopeNotSagaRun { actual_scope } => write!(
                f,
                "launchd adapter setup refused: run_key scope {} is not saga_run",
                actual_scope.name()
            ),
            Self::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "launchd adapter setup refused: fingerprint digest_key length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::DigestContextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "launchd adapter setup refused: fingerprint context length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::UnregisteredIdempotencyStoreMember { identifier } => write!(
                f,
                "launchd adapter setup refused: idempotency store member {} is unregistered or miskeyed",
                identifier.name()
            ),
            Self::StoreComposition(refusal) => write!(
                f,
                "launchd adapter setup refused by idempotency-store composition: {refusal}"
            ),
            Self::FilesystemIdentifierMismatch { expected, actual } => write!(
                f,
                "launchd adapter setup refused: filesystem identifier mismatch expected {} actual {}",
                expected.name(),
                actual.name()
            ),
            Self::FilesystemComposition(refusal) => write!(
                f,
                "launchd adapter setup refused by filesystem composition: {refusal}"
            ),
        }
    }
}

impl Error for LaunchdAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StoreComposition(refusal) => Some(refusal),
            Self::FilesystemComposition(refusal) => Some(refusal),
            Self::RunKeyScopeNotSagaRun { .. }
            | Self::FingerprintDigestKeyExceedsMaximum { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::UnregisteredIdempotencyStoreMember { .. }
            | Self::FilesystemIdentifierMismatch { .. } => None,
        }
    }
}

/// Direct two-arm return alias for [`LaunchdLifecycleAdapter::try_new`] and [`super::construct_launchd_adapter`].
pub type LaunchdLifecycleAdapterTryNewReturn =
    Result<LaunchdLifecycleAdapter, LaunchdAdapterSetupError>;

/// Uniquely owned macOS `launchd` `ILifecyclePort` process-boundary adapter handle.
pub struct LaunchdLifecycleAdapter {
    pub(super) settings: LaunchdLifecycleSettings,
    pub(super) declaration: LaunchdLifecycleDeclaration,
    pub(super) filesystem: LaunchdFilesystemCollaborator,
    pub(super) idempotency_store: LaunchdIdempotencyStoreCollaborator,
    pub(super) fingerprint_config: LaunchdAdapterFingerprintConfig,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) holder_instance_id: u64,
    pub(super) clock: Box<dyn AdapterClock>,
    pub(super) supervisor: Box<dyn LaunchctlSupervisor>,
    pub(super) staged_commands: Mutex<
        BTreeMap<(IdempotencyNamespace, ExecutionStageIdempotencyKey), LifecycleCommandProduct>,
    >,
}

impl Debug for LaunchdLifecycleAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchdLifecycleAdapter")
            .field("declaration", &self.declaration)
            .field("filesystem", &self.filesystem)
            .field("idempotency_store", &self.idempotency_store)
            .field("fingerprint_config", &self.fingerprint_config)
            .field("run_key_scope", &self.run_key.scope_kind())
            .finish()
    }
}

/// Fieldless dependency struct for four-slot [`super::construct_launchd_adapter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructLaunchdAdapterDeps {}

/// Fieldless parameter struct for four-slot [`super::construct_launchd_adapter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructLaunchdAdapterParams {}

/// Standalone four-slot composition-root factory function pointer implemented by [`super::construct_launchd_adapter`].
pub type ConstructLaunchdAdapterFn = fn(
    &ConstructLaunchdAdapterDeps,
    ConstructLaunchdAdapterParams,
    LaunchdLifecycleAdapterConstructorParams,
) -> LaunchdLifecycleAdapterTryNewReturn;
