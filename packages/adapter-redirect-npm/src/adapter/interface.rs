//! Public constants, setup error, collaborator/parameter structs, [`NpmRedirectAdapter`], and internal journal types for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedServiceSettlement,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, FilesystemIdentifier, StagingTempKeyDescriptor,
};
use filesystem_port::reconcile::SharedFilesystemPort;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, SingleUseCustodySlotForm,
};
use protocol_products::deployment_identity::PrincipalId;
use redirect_port::declaration::{
    RedirectBackupSnapshot, RedirectDeclarationError, RedirectLoopbackPort,
    RedirectMemberDeclaration, RedirectOutput, RedirectOutputSlotForms, RedirectScopedBinding,
};
use redirect_port::error::RedirectError;
use redirect_port::port::RedirectSettlementObservation;
use redirect_port::reconcile::ValidatedRedirectBindingParts;
use zeroize::Zeroize;

use crate::settings::NpmRedirectSettings;

/// Canonical direct `tracing` target for every span and structured event emitted by [`NpmRedirectAdapter`] (`RO-04`, `RO-05@v2`).
pub const NPM_REDIRECT_TRACING_TARGET: &str = "adapter_redirect_npm::adapter";

/// Required `256`-bit `SecretFormDescriptor::DerivedKeyMaterial` key width (`32_usize`) for input fingerprinting and `.npmrc` commitment derivation.
pub const NPM_REDIRECT_DIGEST_KEY_BYTES: usize = 32_usize;

/// Non-empty `48`-byte `NIST SP 800-185` `KMAC256` customization tag isolating `.npmrc` content commitments from every other family.
pub const NPM_REDIRECT_CONFIG_ROOT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.adapter-redirect-npm.config-root.v1";

/// Canonical single-segment `ScopedRelativePath` entry name (`".npmrc"`) beneath [`FilesystemHolderScope::PackageManagerConfigScope`].
pub const NPMRC_TARGET_RELATIVE_PATH: &str = ".npmrc";

/// Deterministic beginning marker line bracketing the managed `registry=http://127.0.0.1:<port>/` directive in `.npmrc`.
pub const NPMRC_MANAGED_BEGIN_MARKER: &str = "# chaintorrent-redirect:begin";

/// Deterministic ending marker line bracketing the managed `registry=http://127.0.0.1:<port>/` directive in `.npmrc`.
pub const NPMRC_MANAGED_END_MARKER: &str = "# chaintorrent-redirect:end";

/// Distinct secret-free pre-run construction error returned by [`NpmRedirectAdapter::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmRedirectAdapterSetupError {
    /// Settings-projected `RedirectMemberDeclaration` validation failed, preserving [`RedirectDeclarationError`] via [`Error::source`].
    Declaration(RedirectDeclarationError),
    /// Supplied digest key did not match `SecretFormDescriptor::DerivedKeyMaterial { declared_byte_length: NPM_REDIRECT_DIGEST_KEY_BYTES }`.
    InvalidDigestKeyForm {
        /// Actual [`SecretFormDescriptor`] carried by `params.digest_key`.
        actual_form: SecretFormDescriptor,
    },
    /// Supplied digest key bytes were all zero.
    AllZeroDigestKeyMaterial,
    /// `params.filesystem.declaration.identifier()` disagreed with `params.filesystem_member`.
    UnregisteredFilesystemMember {
        /// Requested filesystem member identifier.
        filesystem_member: FilesystemIdentifier,
    },
    /// `params.filesystem.declaration.holder_scope()` was not [`FilesystemHolderScope::PackageManagerConfigScope`].
    InvalidFilesystemHolderScope {
        /// Actual [`FilesystemHolderScope`] declared on `params.filesystem.declaration`.
        actual_scope: FilesystemHolderScope,
    },
    /// `params.idempotency_store.members` did not contain `params.store_member`.
    UnregisteredStoreMember {
        /// Requested idempotency-store member identifier absent from `params.idempotency_store.members`.
        store_member: IdempotencyStoreIdentifier,
    },
    /// `params.initial_unix_millis` was below `MIN_ISSUED_AT_UNIX_MILLIS` (`1`).
    ZeroInitialUnixMillis,
}

impl fmt::Display for NpmRedirectAdapterSetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Declaration(err) => write!(f, "npm redirect member declaration error: {err}"),
            Self::InvalidDigestKeyForm { actual_form } => write!(
                f,
                "invalid npm redirect digest key form: expected DerivedKeyMaterial({NPM_REDIRECT_DIGEST_KEY_BYTES}), got {actual_form:?}"
            ),
            Self::AllZeroDigestKeyMaterial => {
                write!(f, "npm redirect digest key material must not be all zero")
            }
            Self::UnregisteredFilesystemMember { filesystem_member } => write!(
                f,
                "filesystem collaborator declaration does not match registered member `{}`",
                filesystem_member.name()
            ),
            Self::InvalidFilesystemHolderScope { actual_scope } => write!(
                f,
                "filesystem collaborator holder scope `{}` must be `package_manager_config_scope`",
                actual_scope.name()
            ),
            Self::UnregisteredStoreMember { store_member } => write!(
                f,
                "idempotency store collaborator is missing registered member `{}`",
                store_member.name()
            ),
            Self::ZeroInitialUnixMillis => {
                write!(f, "initial observed Unix timestamp must be non-zero")
            }
        }
    }
}

impl Error for NpmRedirectAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::InvalidDigestKeyForm { .. }
            | Self::AllZeroDigestKeyMaterial
            | Self::UnregisteredFilesystemMember { .. }
            | Self::InvalidFilesystemHolderScope { .. }
            | Self::UnregisteredStoreMember { .. }
            | Self::ZeroInitialUnixMillis => None,
        }
    }
}

/// Constructed least-authority `filesystem-port` collaborator pairing its [`FilesystemDeclaration`] with a shared [`SharedFilesystemPort`] handle.
#[derive(Clone)]
pub struct NpmRedirectFilesystemCollaborator {
    /// Pre-fold member declaration confined to [`FilesystemHolderScope::PackageManagerConfigScope`].
    pub declaration: FilesystemDeclaration,
    /// Shared dynamically dispatchable `IFilesystemPort` handle.
    pub port: SharedFilesystemPort,
}

impl fmt::Debug for NpmRedirectFilesystemCollaborator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NpmRedirectFilesystemCollaborator")
            .field("declaration", &self.declaration)
            .field("port", &"SharedFilesystemPort(Arc<dyn IFilesystemPort>)")
            .finish()
    }
}

/// Construction parameters consumed by [`NpmRedirectAdapter::try_new`].
#[derive(Clone)]
pub struct NpmRedirectAdapterParams {
    /// Pre-fold validated operational configuration for `adapter-redirect-npm`.
    pub settings: NpmRedirectSettings,
    /// Non-zero `32`-byte `DerivedKeyMaterial` key used for input fingerprinting and `.npmrc` commitment derivation.
    pub digest_key: SecretWrapper,
    /// Registered `filesystem-port` member identifier matching `filesystem.declaration.identifier()`.
    pub filesystem_member: FilesystemIdentifier,
    /// Confined `PackageManagerConfigScope` filesystem collaborator.
    pub filesystem: NpmRedirectFilesystemCollaborator,
    /// Registered durable `idempotency-store-port` collaborator map.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Registered `idempotency-store-port` member identifier present in `idempotency_store.members`.
    pub store_member: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority namespace, timing policy, tables, and operations for store calls.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Initial logical observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

impl fmt::Debug for NpmRedirectAdapterParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NpmRedirectAdapterParams")
            .field("settings", &self.settings)
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .field("filesystem_member", &self.filesystem_member)
            .field("filesystem", &self.filesystem)
            .field("idempotency_store", &self.idempotency_store)
            .field("store_member", &self.store_member)
            .field("store_plan_params", &self.store_plan_params)
            .field("initial_unix_millis", &self.initial_unix_millis)
            .finish()
    }
}

/// Direct two-arm construction outcome returned by [`NpmRedirectAdapter::try_new`].
pub type NpmRedirectAdapterReturn = Result<NpmRedirectAdapter, NpmRedirectAdapterSetupError>;

/// Process-boundary `IRedirectPort` adapter for `RedirectIdentifier::Npm` over a private `.npmrc` parser/writer, `filesystem-port`, and `idempotency-store-port` (`SI-07@v3`, `IC-06@v4`, `XA-03@v4`, `XA-04`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07@v3, IC-06@v4, BRANCH-ADAPTER-NEW-INVALID-DIGEST-KEY
/// // Contract: NpmRedirectAdapter::try_new refuses all-zero digest keys fail-closed with AllZeroDigestKeyMaterial before touching collaborators.
/// // Arrange: validated NpmRedirectSettings, an all-zero 32-byte DerivedKeyMaterial SecretWrapper, a stub IFilesystemPort, and an empty IdempotencyStoreCallDeps.
/// // Act: invoke NpmRedirectAdapter::try_new.
/// // Assert: try_new returns Err(NpmRedirectAdapterSetupError::AllZeroDigestKeyMaterial).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use adapter_redirect_npm::adapter::{
///     NPM_REDIRECT_DIGEST_KEY_BYTES, NpmRedirectAdapter, NpmRedirectAdapterParams,
///     NpmRedirectAdapterSetupError, NpmRedirectFilesystemCollaborator,
/// };
/// use adapter_redirect_npm::settings::admit_npm_redirect_settings_bytes;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use filesystem_port::declaration::{
///     FilesystemDeclaration, FilesystemDeclarationParams, FilesystemHolderScope,
///     FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
///     PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::port::{
///     FilesystemPortCallFuture, FilesystemPortCallParams, FilesystemPortCallPayload,
///     IFilesystemPort,
/// };
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
///
/// struct UnusedFsPort;
///
/// impl IFilesystemPort for UnusedFsPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: FilesystemPortCallParams,
///         _payload: FilesystemPortCallPayload,
///     ) -> FilesystemPortCallFuture<'a> {
///         Box::pin(std::future::pending())
///     }
/// }
///
/// // Arrange
/// let settings = admit_npm_redirect_settings_bytes(
///     br#"{"schema_version":1,"user_npmrc_root_prefix":"/home/alice","workspace_root_prefix":"/workspaces/app"}"#,
/// )?;
/// let zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
///         declared_byte_length: NPM_REDIRECT_DIGEST_KEY_BYTES,
///     },
///     secret_bytes: vec![0_u8; NPM_REDIRECT_DIGEST_KEY_BYTES],
/// })?;
/// let fs_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
///     admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
///     admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::NamedRelativeEntry {
///         holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
///         max_relative_depth: 2,
///     }]),
///     admitted_permission_forms: BTreeSet::from([PrincipalPermissionFormDescriptor::FileReadWrite]),
///     admitted_atomic_write_forms: BTreeSet::new(),
///     admitted_single_use_forms: BTreeSet::new(),
///     admitted_finality_declarations: BTreeSet::new(),
///     max_supported_io_bytes: 262_144,
///     max_supported_deadline_millis: 10_000,
/// })?;
/// let store_plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "stage.redirect.npm".to_owned(),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(
///         RetentionAndLeasePolicyConstructorParams {
///             lease_duration_millis: 5_000,
///             retention_duration_millis: 60_000,
///         },
///     )?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
///     additional_operations: BTreeSet::new(),
/// });
///
/// // Act
/// let refused = NpmRedirectAdapter::try_new(NpmRedirectAdapterParams {
///     settings,
///     digest_key: zero_key,
///     filesystem_member: FilesystemIdentifier::Os,
///     filesystem: NpmRedirectFilesystemCollaborator {
///         declaration: fs_decl,
///         port: Arc::new(UnusedFsPort),
///     },
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     store_member: IdempotencyStoreIdentifier::Redb,
///     store_plan_params,
///     initial_unix_millis: 1_700_000_000_000,
/// });
///
/// // Assert
/// assert_eq!(
///     refused.err(),
///     Some(NpmRedirectAdapterSetupError::AllZeroDigestKeyMaterial)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct NpmRedirectAdapter {
    pub(super) settings: NpmRedirectSettings,
    pub(super) declaration: RedirectMemberDeclaration,
    pub(super) digest_key: SecretWrapper,
    pub(super) filesystem_member: FilesystemIdentifier,
    pub(super) filesystem: NpmRedirectFilesystemCollaborator,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_member: IdempotencyStoreIdentifier,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) observed_unix_millis: Arc<AtomicU64>,
    pub(super) journal: Arc<Mutex<AdapterJournalState>>,
}

impl fmt::Debug for NpmRedirectAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NpmRedirectAdapter")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("digest_key_form", &self.digest_key.form_descriptor())
            .field("filesystem_member", &self.filesystem_member)
            .field("filesystem", &self.filesystem)
            .field("idempotency_store", &self.idempotency_store)
            .field("store_member", &self.store_member)
            .field("store_plan_params", &self.store_plan_params)
            .finish()
    }
}

/// Zeroize-on-drop byte buffer keeping transient `.npmrc` payloads secret-free after use.
pub(super) struct ZeroizingBytes {
    bytes: Vec<u8>,
}

impl ZeroizingBytes {
    pub(super) const fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) fn clone_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

impl Clone for ZeroizingBytes {
    fn clone(&self) -> Self {
        Self {
            bytes: self.bytes.clone(),
        }
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Stored provisional backup metadata enabling `.bak` retirement on finalization and exact restoration on post-finalize revert.
#[derive(Clone)]
pub(super) struct ProvisionalBackupRecord {
    pub(super) staging_key: StagingTempKeyDescriptor,
    pub(super) prior_npmrc_bytes: Option<ZeroizingBytes>,
    pub(super) bak_retired: bool,
}

/// Recorded execution inputs retained in the adapter journal for unfenced key-resume and fenced reconciliation.
#[derive(Clone)]
pub(super) struct RecordedExecutionInputs {
    pub(super) expected_output_forms: RedirectOutputSlotForms,
    pub(super) custodied_input_slots: Vec<SingleUseCustodySlotForm>,
    pub(super) authorizing_principal: PrincipalId,
    pub(super) scoped_binding: RedirectScopedBinding,
    pub(super) target_binding: ValidatedRedirectBindingParts,
    pub(super) loopback_port: RedirectLoopbackPort,
    pub(super) prior_snapshot: Option<RedirectBackupSnapshot>,
}

/// Recorded outcome of a keyed host transition.
#[derive(Clone)]
pub(super) enum RecordedExecutionOutcome {
    InFlightUnapplied,
    Committed(Box<RedirectOutput>),
    ObservedServiceState(Box<ObservedServiceSettlement>),
}

/// One keyed entry in the adapter's synchronous execution journal.
#[derive(Clone)]
pub(super) struct RecordedExecutionEntry {
    pub(super) highest_fencing_token: FencingToken,
    pub(super) inputs: RecordedExecutionInputs,
    pub(super) outcome: RecordedExecutionOutcome,
}

/// Reclaimed execution context cached by `observe_settlement` for subsequent fenced `ResumeByKey` execution.
#[derive(Clone)]
pub(super) struct CachedReclaimedContext {
    pub(super) expected_output_forms: RedirectOutputSlotForms,
    pub(super) authorizing_principal: PrincipalId,
    pub(super) scoped_binding: RedirectScopedBinding,
    pub(super) target_binding: ValidatedRedirectBindingParts,
    pub(super) loopback_port: RedirectLoopbackPort,
    pub(super) prior_snapshot: Option<RedirectBackupSnapshot>,
}

/// Single synchronous mutex state owned by [`NpmRedirectAdapter`].
#[derive(Default)]
pub(super) struct AdapterJournalState {
    pub(super) executions: BTreeMap<ExecutionStageIdempotencyKey, RecordedExecutionEntry>,
    pub(super) reclaimed_contexts:
        BTreeMap<(ExecutionStageIdempotencyKey, FencingToken), CachedReclaimedContext>,
    pub(super) provisional_backups: BTreeMap<ExecutionStageIdempotencyKey, ProvisionalBackupRecord>,
}

/// Internal boxed-error return alias for `invoke` helpers.
pub(super) type InternalInvokeReturn = Result<RedirectOutput, Box<RedirectError>>;

/// Internal boxed-error return alias for `observe_settlement` helpers.
pub(super) type InternalObserveReturn = Result<RedirectSettlementObservation, Box<RedirectError>>;

/// Acquires `journal` synchronously, recovering poisoned mutex guards without panicking.
pub(super) fn lock_journal(
    journal: &Mutex<AdapterJournalState>,
) -> std::sync::MutexGuard<'_, AdapterJournalState> {
    match journal.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
