//! Public constants, constructor dependency and parameter objects, setup error, return alias, and [`WindowsServiceLifecycleAdapter`] struct definition for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use filesystem_port::acceptance::FilesystemCompositionRefusal;
use filesystem_port::declaration::{
    AtomicWriteFormDescriptor, FilesystemDeclaration, FilesystemFinalityDeclaration,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemPathFormDescriptor,
};
use filesystem_port::reconcile::SharedFilesystemPort;
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{IdempotencyNamespace, IdempotencyStoreIdentifier};
use lifecycle_port::declaration::{
    LifecycleAuthorizationView, LifecycleCommandProduct, LifecycleMemberDeclaration,
};
use zeroize::Zeroize;

use crate::settings::WindowsServiceLifecycleSettings;

use super::scm_backend::WindowsScmSupervisor;

/// Canonical `tracing` target attached to every adapter span and structured outcome event (`RO-04`, `RO-05@v2`).
pub const WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET: &str =
    "adapter_lifecycle_windows_service::adapter";

/// Canonical prefix framing `ServiceDeduplicationIdentity::HostResource` labels (`XA-03@v2`).
pub const WINDOWS_SERVICE_DEDUP_LABEL_PREFIX: &str =
    "chaintorrent.adapter-lifecycle-windows-service.v1";

/// Canonical single-segment relative directory beneath `FilesystemHolderScope::ServiceLifecycleStore` confining single-instance lock marker files (`IC-03@v2`).
pub const WINDOWS_SERVICE_LOCK_FILESYSTEM_SUBDIR: &str = "windows-service-locks";

/// Canonical holder-scoped `IdempotencyNamespace` default used by `test-support` builders (`XA-03@v2`).
pub const DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE: &str = "chaintorrent.lifecycle.windows_service";

/// Zeroize-on-drop wrapper around the public `KMAC256` fingerprint transcript context bytes.
pub(super) struct FingerprintContextBuffer(pub(super) Vec<u8>);

impl Drop for FingerprintContextBuffer {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Validated holder-scoped filesystem capability bundle cached during [`WindowsServiceLifecycleAdapter::try_new`].
#[derive(Clone, Copy)]
pub(super) struct AdmittedFilesystemPlanBundle {
    pub(super) root_path_form: FilesystemPathFormDescriptor,
    pub(super) lock_entry_path_form: FilesystemPathFormDescriptor,
    pub(super) lock_max_relative_depth: u8,
    pub(super) lock_write_form: AtomicWriteFormDescriptor,
    pub(super) resumable_finality: FilesystemFinalityDeclaration,
    pub(super) max_io_bytes: u64,
    pub(super) max_deadline_millis: u64,
}

/// Staged in-flight command and optional decoded authorization view retained for `ResumeByKey` recovery.
#[derive(Clone)]
pub(super) struct StagedCommandEntry {
    pub(super) command: LifecycleCommandProduct,
    pub(super) authorization_view: Option<LifecycleAuthorizationView>,
}

/// Deterministic key indexing staged in-flight commands for `ResumeByKey` recovery.
pub(super) type StagedCommandKey = (IdempotencyNamespace, ExecutionStageIdempotencyKey);

/// Collaborator dependency bundle injected into [`WindowsServiceLifecycleAdapter::try_new`] (`Clone`, metadata-only `Debug`, `Send + Sync + 'static`).
#[derive(Clone)]
pub struct WindowsServiceLifecycleAdapterDeps {
    /// Static `filesystem-port` declaration required to bind [`FilesystemHolderScope::ServiceLifecycleStore`].
    pub filesystem_declaration: FilesystemDeclaration,
    /// Shared dynamically dispatchable `IFilesystemPort` handle invoked strictly through `filesystem-port/call`.
    pub filesystem_port: SharedFilesystemPort,
    /// Registered durable `idempotency-store-port` member table invoked strictly through `idempotency-store-port/call`.
    pub idempotency_store: IdempotencyStoreCallDeps,
}

impl Debug for WindowsServiceLifecycleAdapterDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsServiceLifecycleAdapterDeps")
            .field("filesystem_declaration", &self.filesystem_declaration)
            .field(
                "filesystem_port",
                &"SharedFilesystemPort(Arc<dyn IFilesystemPort>)",
            )
            .field("idempotency_store", &self.idempotency_store)
            .finish()
    }
}

/// Admitted settings, filesystem identifier, idempotency-store plan parameters, and `KMAC256` fingerprinting inputs for [`WindowsServiceLifecycleAdapter::try_new`] (`Clone`, form-descriptor-only `Debug`, `Send + Sync + 'static`).
#[derive(Clone)]
pub struct WindowsServiceLifecycleAdapterParams {
    /// Validated Windows SCM settings binding `WindowsService`, `Windows`, `SystemElevated`, and non-widening hardening invariants.
    pub settings: WindowsServiceLifecycleSettings,
    /// Selected `filesystem-port` member identifier matching `deps.filesystem_declaration.identifier()`.
    pub filesystem_identifier: FilesystemIdentifier,
    /// Holder-scoped `idempotency-store-port` member identifier and least-authority plan parameters.
    pub store_call_params: IdempotencyStoreCallParams,
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` `InputFingerprint` derivation without exposing raw secret bytes.
    pub fingerprint_secret: SecretWrapper,
    /// Zeroize-on-drop `KMAC256` PRF key wrapper bounded to `<= MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub fingerprint_digest_key: SecretWrapper,
    /// Public transcript context bytes bounded to `<= MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
    pub fingerprint_context: Vec<u8>,
}

impl Debug for WindowsServiceLifecycleAdapterParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsServiceLifecycleAdapterParams")
            .field("settings", &self.settings)
            .field("filesystem_identifier", &self.filesystem_identifier)
            .field("store_call_params", &self.store_call_params)
            .field("fingerprint_secret", &self.fingerprint_secret)
            .field("fingerprint_digest_key", &self.fingerprint_digest_key)
            .field("fingerprint_context_bytes", &self.fingerprint_context.len())
            .finish()
    }
}

/// Distinct pre-run adapter construction refusal separate from runtime `LifecycleError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero raw secret bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsServiceLifecycleAdapterSetupError {
    /// Supplied `FilesystemDeclaration` was scoped outside [`FilesystemHolderScope::ServiceLifecycleStore`].
    FilesystemScopeMismatch {
        /// Actual holder scope declared on `deps.filesystem_declaration`.
        actual_scope: FilesystemHolderScope,
    },
    /// Supplied `params.filesystem_identifier` disagreed with `deps.filesystem_declaration.identifier()`.
    FilesystemIdentifierMismatch {
        /// Expected identifier from `params.filesystem_identifier`.
        expected: FilesystemIdentifier,
        /// Actual identifier declared on `deps.filesystem_declaration`.
        actual: FilesystemIdentifier,
    },
    /// Required lock-marker stage plan failed `accept_filesystem_stage` against `deps.filesystem_declaration`.
    FilesystemAcceptance(Box<FilesystemCompositionRefusal>),
    /// Selected `params.store_call_params.identifier` was absent or miskeyed in `deps.idempotency_store.members`.
    UnregisteredIdempotencyStoreMember {
        /// Unregistered or miskeyed idempotency-store identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Required `StageLeasesAndOutcomes` operation failed `accept_idempotency_store_forms`.
    IdempotencyStoreAcceptance(Box<IdempotencyStoreCompositionRefusal>),
    /// `params.fingerprint_digest_key` exceeded `MAX_DIGEST_KEY_BYTE_LENGTH`.
    FingerprintDigestKeyExceedsMaximum {
        /// Actual byte length of `fingerprint_digest_key`.
        actual_bytes: usize,
        /// Inclusive maximum allowed digest-key byte length.
        max_bytes: usize,
    },
    /// `params.fingerprint_context` exceeded `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
    FingerprintContextExceedsMaximum {
        /// Actual byte length of `fingerprint_context`.
        actual_bytes: usize,
        /// Inclusive maximum allowed transcript context byte length.
        max_bytes: usize,
    },
}

/// Direct two-arm return alias for [`WindowsServiceLifecycleAdapter::try_new`].
pub type WindowsServiceLifecycleAdapterTryNewReturn =
    Result<WindowsServiceLifecycleAdapter, WindowsServiceLifecycleAdapterSetupError>;

/// Process-boundary Windows Service Control Manager (SCM) `ILifecyclePort` adapter (`Send + Sync + 'static`, metadata-only `Debug`, zero leaked Win32 handles).
pub struct WindowsServiceLifecycleAdapter {
    pub(super) settings: WindowsServiceLifecycleSettings,
    pub(super) declaration: LifecycleMemberDeclaration,
    pub(super) filesystem_declaration: FilesystemDeclaration,
    pub(super) filesystem_identifier: FilesystemIdentifier,
    pub(super) filesystem_port: SharedFilesystemPort,
    pub(super) filesystem_plan_bundle: AdmittedFilesystemPlanBundle,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_call_params: IdempotencyStoreCallParams,
    pub(super) fingerprint_secret: SecretWrapper,
    pub(super) fingerprint_digest_key: SecretWrapper,
    pub(super) fingerprint_context: FingerprintContextBuffer,
    pub(super) supervisor: Arc<dyn WindowsScmSupervisor>,
    pub(super) staged_commands: Arc<Mutex<BTreeMap<StagedCommandKey, StagedCommandEntry>>>,
    pub(super) instance_id: u64,
}

impl Debug for WindowsServiceLifecycleAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsServiceLifecycleAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("filesystem_identifier", &self.filesystem_identifier)
            .field("store_call_params", &self.store_call_params)
            .field("instance_id", &self.instance_id)
            .finish()
    }
}
