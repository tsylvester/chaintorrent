//! Public constants, setup refusal error, constructor parameters, return alias, and [`ScheduledTaskLifecycleAdapter`] struct definition for [`super`].

use std::sync::Mutex;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use filesystem_port::acceptance::FilesystemCompositionRefusal;
use filesystem_port::declaration::{FilesystemDeclaration, FilesystemHolderScope};
use filesystem_port::port::BoxedFilesystemPort;
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use lifecycle_port::declaration::LifecycleMemberDeclaration;

use crate::settings::ScheduledTaskLifecycleSettings;

/// Sole `tracing` span and event target emitted by [`ScheduledTaskLifecycleAdapter`] (`RO-04`, `RO-05@v2`, `XA-04`).
pub const SCHEDULED_TASK_TRACING_TARGET: &str = "adapter_lifecycle_scheduled_task::adapter";

/// Canonical deduplication prefix framing `ServiceDeduplicationIdentity::HostResource` labels within `1..=MAX_LOCAL_DEDUPLICATION_LABEL_BYTES` (`512`).
pub const SCHEDULED_TASK_DEDUP_PREFIX: &str = "chaintorrent.adapter-lifecycle-scheduled-task.v1";

/// Suffix forming single-segment `ScopedRelativePath` lock filenames `<unit_name>.lock` under `FilesystemHolderScope::ServiceLifecycleStore`.
pub const SCHEDULED_TASK_LOCK_FILE_SUFFIX: &str = ".lock";

/// Distinct pre-run adapter construction refusal separate from `ScheduledTaskSettingsError`, `ScheduledTaskLifecycleError`, and `LifecycleError`.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-ADAPTER-DEBUG-AND-SETUP-ERROR-DIAGNOSTICS
/// // Contract: ScheduledTaskAdapterSetupError formats secret-free Display diagnostics and returns None from Error::source on local variants.
/// // Arrange: a FilesystemScopeMismatch setup error with ConfigurationStore.
/// // Act: format with Display and query std::error::Error::source.
/// // Assert: Display cites the scope name and Error::source returns None.
/// use std::error::Error;
///
/// use adapter_lifecycle_scheduled_task::adapter::ScheduledTaskAdapterSetupError;
/// use filesystem_port::declaration::FilesystemHolderScope;
///
/// // Arrange
/// let err = ScheduledTaskAdapterSetupError::FilesystemScopeMismatch {
///     actual_scope: FilesystemHolderScope::ConfigurationStore,
/// };
///
/// // Act
/// let message = err.to_string();
/// let source_is_none = err.source().is_none();
///
/// // Assert
/// assert!(message.contains("configuration_store"));
/// assert!(message.contains("service_lifecycle_store"));
/// assert!(source_is_none);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduledTaskAdapterSetupError {
    /// Bound `FilesystemDeclaration::holder_scope()` differed from `FilesystemHolderScope::ServiceLifecycleStore`.
    FilesystemScopeMismatch {
        /// Actual holder scope declared by the rejected filesystem member.
        actual_scope: FilesystemHolderScope,
    },
    /// `accept_filesystem_stage` rejected a required `ServiceLifecycleStore` lock-file operation or form.
    FilesystemComposition(FilesystemCompositionRefusal),
    /// `store_call_params.identifier` was absent or miskeyed inside `IdempotencyStoreCallDeps::members`.
    UnregisteredIdempotencyStoreMember {
        /// Requested idempotency-store member identifier absent or miskeyed.
        identifier: IdempotencyStoreIdentifier,
    },
    /// `accept_idempotency_store_forms` rejected a required stage-lease operation on `StageLeasesAndOutcomes`.
    IdempotencyStoreComposition(IdempotencyStoreCompositionRefusal),
    /// `fingerprint_digest_key` byte length was `0` or exceeded `MAX_DIGEST_KEY_BYTE_LENGTH` (`1_024`).
    InvalidFingerprintDigestKeyLength {
        /// Actual byte length of the rejected digest key wrapper.
        actual_byte_length: usize,
        /// Inclusive maximum allowed digest key byte length.
        max_byte_length: usize,
    },
    /// `fingerprint_context` byte length exceeded `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES` (`32_768`).
    FingerprintContextExceedsMaximum {
        /// Actual byte length of the rejected fingerprint context slice.
        actual_byte_length: usize,
        /// Inclusive maximum allowed fingerprint context byte length.
        max_byte_length: usize,
    },
}

/// Move-only constructor parameter record holding strictly the collaborators called by [`ScheduledTaskLifecycleAdapter`].
pub struct ScheduledTaskLifecycleAdapterConstructorParams {
    /// Pre-fold validated Windows Task Scheduler settings from [`crate::settings`].
    pub settings: ScheduledTaskLifecycleSettings,
    /// Pre-fold validated `ServiceLifecycleStore` declaration for the injected filesystem port.
    pub filesystem_declaration: FilesystemDeclaration,
    /// Uniquely owned dynamically dispatchable `IFilesystemPort` handle scoped to `ServiceLifecycleStore`.
    pub filesystem_port: BoxedFilesystemPort,
    /// Registered durable `idempotency-store-port` member table.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Holder-scoped `idempotency-store-port` call parameters.
    pub store_call_params: IdempotencyStoreCallParams,
    /// Zeroize-on-drop `SecretWrapper` delegating `KMAC256` fingerprinting without exposing raw secret bytes.
    pub fingerprint_secret: SecretWrapper,
    /// Zeroize-on-drop `KMAC256` PRF digest key (`1..=MAX_DIGEST_KEY_BYTE_LENGTH`).
    pub fingerprint_digest_key: SecretWrapper,
    /// Public transcript context bytes (`0..=MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`).
    pub fingerprint_context: Vec<u8>,
}

/// Direct two-arm return alias for [`ScheduledTaskLifecycleAdapter::try_new`].
pub type ScheduledTaskLifecycleAdapterTryNewReturn =
    Result<ScheduledTaskLifecycleAdapter, ScheduledTaskAdapterSetupError>;

/// Private Windows Task Scheduler supervisor backend handle (never exposed publicly).
pub(super) enum ScheduledTaskSupervisorDriver {
    /// Default local user-persistent Windows Task Scheduler driver scoped to `(task_folder_prefix, task_name, lock_root)`.
    Local(Mutex<super::supervisor::LocalScheduledTaskState>),
    /// Deterministic in-process fixture driver shared across `call_port`, `shared_port`, and `competing_port` in `test-support`.
    #[cfg(any(test, feature = "test-support"))]
    Fixture {
        instance_id: u64,
        shared: std::sync::Arc<Mutex<super::supervisor::FixtureScheduledTaskHost>>,
    },
}

/// Move-only `Send + Sync + 'static` `ILifecyclePort` adapter for `LifecycleIdentifier::ScheduledTask` (`LifecycleHostPlatform::Windows`, `LifecyclePrivilegeScope::UserPersistent`, `LifecycleLockScope::UserPrincipalSingleInstance`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-03@v2, XA-04, BRANCH-ADAPTER-SETUP-FILESYSTEM-REFUSAL, BRANCH-ADAPTER-DEBUG-AND-SETUP-ERROR-DIAGNOSTICS
/// // Contract: ScheduledTaskLifecycleAdapter::try_new refuses non-ServiceLifecycleStore filesystem declarations before construction and formats secret-free Debug output omitting raw secret bytes.
/// // Arrange: admitted ScheduledTaskLifecycleSettings, a ConfigurationStore FilesystemDeclaration with a no-op IFilesystemPort, empty IdempotencyStoreCallDeps, and SecretWrappers with recognizable marker bytes.
/// // Act: format ScheduledTaskLifecycleAdapterConstructorParams with Debug and invoke ScheduledTaskLifecycleAdapter::try_new.
/// // Assert: Debug omits the raw secret marker bytes and try_new returns FilesystemScopeMismatch { actual_scope: ConfigurationStore }.
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use adapter_lifecycle_scheduled_task::adapter::{
///     ScheduledTaskAdapterSetupError, ScheduledTaskLifecycleAdapter,
///     ScheduledTaskLifecycleAdapterConstructorParams,
/// };
/// use adapter_lifecycle_scheduled_task::settings::{
///     ScheduledTaskSettingsAdmissionDeps, ScheduledTaskSettingsAdmissionParams,
///     admit_scheduled_task_settings,
/// };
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
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
/// };
/// use serde_json::json;
///
/// struct UnusedFsPort;
///
/// impl IFilesystemPort for UnusedFsPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: FilesystemPortCallParams,
///         _payload: FilesystemPortCallPayload,
///     ) -> FilesystemPortCallFuture<'a> {
///         unreachable!("setup fails before invoking filesystem port")
///     }
/// }
///
/// // Arrange
/// let settings = admit_scheduled_task_settings(
///     &ScheduledTaskSettingsAdmissionDeps {},
///     ScheduledTaskSettingsAdmissionParams {},
///     json!({
///         "schema_version": "v1",
///         "lock_root": "C:\\Users\\holder\\ChainTorrent\\locks"
///     }),
/// )?;
/// let fs_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
///     identifier: FilesystemIdentifier::Os,
///     holder_scope: FilesystemHolderScope::ConfigurationStore,
///     admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
///     admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::NamedRelativeEntry {
///         holder_scope: FilesystemHolderScope::ConfigurationStore,
///         max_relative_depth: 1,
///     }]),
///     admitted_permission_forms: BTreeSet::from([PrincipalPermissionFormDescriptor::FileReadWrite]),
///     admitted_atomic_write_forms: BTreeSet::new(),
///     admitted_single_use_forms: BTreeSet::new(),
///     admitted_finality_declarations: BTreeSet::new(),
///     max_supported_io_bytes: 1_024,
///     max_supported_deadline_millis: 5_000,
/// })?;
/// let store_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "chaintorrent.doctest".to_owned(),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: 5_000,
///         retention_duration_millis: 60_000,
///     })?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
///     additional_operations: BTreeSet::new(),
/// });
/// let marker_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"SECRET_KEY_MARKER_NEVER_IN_DEBUG".to_vec(),
/// })?;
/// let params = ScheduledTaskLifecycleAdapterConstructorParams {
///     settings,
///     filesystem_declaration: fs_decl,
///     filesystem_port: Box::new(UnusedFsPort),
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     store_call_params: IdempotencyStoreCallParams {
///         identifier: IdempotencyStoreIdentifier::Redb,
///         plan_params: store_plan,
///     },
///     fingerprint_secret: marker_key.clone(),
///     fingerprint_digest_key: marker_key,
///     fingerprint_context: b"doctest".to_vec(),
/// };
///
/// // Act
/// let debug_text = format!("{params:?}");
/// let err = ScheduledTaskLifecycleAdapter::try_new(params);
///
/// // Assert
/// assert!(debug_text.contains("ScheduledTaskLifecycleAdapterConstructorParams"));
/// assert!(!debug_text.contains("SECRET_KEY_MARKER_NEVER_IN_DEBUG"));
/// assert_eq!(
///     err.err(),
///     Some(ScheduledTaskAdapterSetupError::FilesystemScopeMismatch {
///         actual_scope: FilesystemHolderScope::ConfigurationStore,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ScheduledTaskLifecycleAdapter {
    pub(super) settings: ScheduledTaskLifecycleSettings,
    pub(super) declaration: LifecycleMemberDeclaration,
    pub(super) filesystem_declaration: FilesystemDeclaration,
    pub(super) filesystem_port: BoxedFilesystemPort,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_call_params: IdempotencyStoreCallParams,
    pub(super) fingerprint_secret: SecretWrapper,
    pub(super) fingerprint_digest_key: SecretWrapper,
    pub(super) fingerprint_context: Vec<u8>,
    pub(super) supervisor: ScheduledTaskSupervisorDriver,
}
