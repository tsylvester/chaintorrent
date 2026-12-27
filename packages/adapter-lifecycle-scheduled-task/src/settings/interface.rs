//! Public constants, closed-set identifiers, validated value objects, admission slot types, and pre-fold configuration error surface for [`super`].

use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
    LifecyclePrivilegeScope, LifecycleUnitName,
};

/// Non-configurable lifecycle member identifier for the Windows Task Scheduler adapter.
pub const SCHEDULED_TASK_LIFECYCLE_IDENTIFIER: LifecycleIdentifier =
    LifecycleIdentifier::ScheduledTask;

/// Non-configurable host platform for the Windows Task Scheduler adapter.
pub const SCHEDULED_TASK_HOST_PLATFORM: LifecycleHostPlatform = LifecycleHostPlatform::Windows;

/// Non-configurable privilege scope for the Windows Task Scheduler adapter.
pub const SCHEDULED_TASK_PRIVILEGE_SCOPE: LifecyclePrivilegeScope =
    LifecyclePrivilegeScope::UserPersistent;

/// Non-configurable single-instance lock scope for the Windows Task Scheduler adapter.
pub const SCHEDULED_TASK_LOCK_SCOPE: LifecycleLockScope =
    LifecycleLockScope::UserPrincipalSingleInstance;

/// Pre-parse maximum serialized UTF-8 byte length for untrusted settings JSON documents (`4 KiB`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096;

/// Pre-parse maximum JSON nesting depth with the root object at depth `1` (`4`).
pub const MAX_SETTINGS_JSON_DEPTH: usize = 4;

/// Pre-parse maximum total JSON value and object-entry node count (`64`).
pub const MAX_SETTINGS_JSON_NODES: usize = 64;

/// Maximum top-level JSON object key count admitted ahead of field lookup (`16`).
pub const MAX_SETTINGS_OBJECT_KEYS: usize = 16;

/// Inclusive minimum byte length of a validated [`ScheduledTaskFolderPrefix`] (`2`).
pub const MIN_TASK_FOLDER_PREFIX_BYTES: usize = 2;

/// Inclusive maximum byte length of a validated [`ScheduledTaskFolderPrefix`] (`128`).
pub const MAX_TASK_FOLDER_PREFIX_BYTES: usize = 128;

/// Default Windows Task Scheduler folder prefix applied when `"task_folder_prefix"` is omitted.
pub const DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX: &str = "\\ChainTorrent";

/// Inclusive minimum byte length of a validated [`ScheduledTaskLockRoot`] (`4`).
pub const MIN_LOCK_ROOT_BYTES: usize = 4;

/// Inclusive maximum byte length of a validated [`ScheduledTaskLockRoot`] (`240`).
pub const MAX_LOCK_ROOT_BYTES: usize = 240;

/// Default Windows Task Scheduler task name applied when `"task_name"` is omitted.
pub const DEFAULT_SCHEDULED_TASK_NAME: &str = "chaintorrent-daemon";

/// Default supervisor operation deadline in milliseconds (`15_000`) when omitted.
pub const DEFAULT_SUPERVISOR_DEADLINE_MILLIS: u64 = 15_000;

/// Inclusive minimum supervisor retry attempt count (`0`).
pub const MIN_RETRY_ATTEMPTS: u32 = 0;

/// Inclusive maximum supervisor retry attempt count (`8`).
pub const MAX_RETRY_ATTEMPTS: u32 = 8;

/// Fail-closed default supervisor retry attempt count (`0`, zero retries unless opted in).
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u32 = 0;

/// Inclusive minimum retry backoff duration in milliseconds (`50`).
pub const MIN_RETRY_BACKOFF_MILLIS: u64 = 50;

/// Inclusive maximum retry backoff duration in milliseconds (`30_000`).
pub const MAX_RETRY_BACKOFF_MILLIS: u64 = 30_000;

/// Default initial retry backoff duration in milliseconds (`100`) when omitted.
pub const DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS: u64 = 100;

/// Default maximum retry backoff duration in milliseconds (`2_000`) when omitted.
pub const DEFAULT_MAX_RETRY_BACKOFF_MILLIS: u64 = 2_000;

/// Closed identifier naming every wire-coded identifier domain in [`super`] for typed refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-06@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: ScheduledTaskSettingsDomain maps all three closed domains to canonical spellings and nonzero wire codes 1..=3 that round-trip.
/// // Arrange: ScheduledTaskSettingsDomain::ALL.
/// // Act: project name() and wire_code() and re-admit each variant through try_from_name and try_from_wire_code.
/// // Assert: spellings equal ("domain", "schema_version", "field"), wire codes equal 1..=3, and admissions round-trip.
/// use adapter_lifecycle_scheduled_task::settings::{
///     ScheduledTaskSettingsDomain, ScheduledTaskSettingsError,
/// };
///
/// // Arrange
/// let all = ScheduledTaskSettingsDomain::ALL;
///
/// // Act
/// let projected: Vec<(&'static str, u8)> =
///     all.iter().map(|domain| (domain.name(), domain.wire_code())).collect();
///
/// // Assert
/// assert_eq!(
///     projected,
///     vec![("domain", 1_u8), ("schema_version", 2_u8), ("field", 3_u8)]
/// );
/// for domain in all {
///     assert_eq!(ScheduledTaskSettingsDomain::try_from_name(domain.name()), Ok(domain));
///     assert_eq!(ScheduledTaskSettingsDomain::try_from_wire_code(domain.wire_code()), Ok(domain));
/// }
/// # Ok::<(), ScheduledTaskSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduledTaskSettingsDomain {
    /// [`ScheduledTaskSettingsDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// [`ScheduledTaskSettingsSchemaVersion`] (`"schema_version"`, wire code `2_u8`).
    SchemaVersion,
    /// [`ScheduledTaskSettingsField`] (`"field"`, wire code `3_u8`).
    Field,
}

/// Two-arm boundary admission return type for [`ScheduledTaskSettingsDomain`].
pub type ScheduledTaskSettingsDomainAdmissionReturn =
    Result<ScheduledTaskSettingsDomain, ScheduledTaskSettingsError>;

/// Closed additive-versioned settings document schema identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduledTaskSettingsSchemaVersion {
    /// Initial schema version (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`ScheduledTaskSettingsSchemaVersion`].
pub type ScheduledTaskSettingsSchemaVersionAdmissionReturn =
    Result<ScheduledTaskSettingsSchemaVersion, ScheduledTaskSettingsError>;

/// Closed JSON configuration field identifier admitted by [`super::admit_scheduled_task_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduledTaskSettingsField {
    /// Required schema version key (`"schema_version"`, wire code `1_u8`).
    SchemaVersion,
    /// Optional Task Scheduler task name key (`"task_name"`, wire code `2_u8`).
    TaskName,
    /// Optional Task Scheduler folder prefix key (`"task_folder_prefix"`, wire code `3_u8`).
    TaskFolderPrefix,
    /// Required local Windows lock root directory key (`"lock_root"`, wire code `4_u8`).
    LockRoot,
    /// Optional supervisor call deadline in milliseconds (`"supervisor_deadline_millis"`, wire code `5_u8`).
    SupervisorDeadlineMillis,
    /// Optional maximum retry attempts (`"max_retry_attempts"`, wire code `6_u8`).
    MaxRetryAttempts,
    /// Optional initial retry backoff in milliseconds (`"initial_retry_backoff_millis"`, wire code `7_u8`).
    InitialRetryBackoffMillis,
    /// Optional maximum retry backoff in milliseconds (`"max_retry_backoff_millis"`, wire code `8_u8`).
    MaxRetryBackoffMillis,
}

/// Two-arm boundary admission return type for [`ScheduledTaskSettingsField`].
pub type ScheduledTaskSettingsFieldAdmissionReturn =
    Result<ScheduledTaskSettingsField, ScheduledTaskSettingsError>;

/// Constructor parameters for [`ScheduledTaskFolderPrefix::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScheduledTaskFolderPrefixConstructorParams {
    /// Candidate Windows Task Scheduler folder prefix (`2..=128` bytes, leading `\`, segments `[A-Za-z0-9._-]`).
    pub prefix: String,
}

/// Two-arm constructor return type for [`ScheduledTaskFolderPrefix::try_new`].
pub type ScheduledTaskFolderPrefixTryNewReturn =
    Result<ScheduledTaskFolderPrefix, ScheduledTaskSettingsError>;

/// Validated Windows Task Scheduler folder prefix bounded to `2..=128` ASCII bytes.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-06@v2, BRANCH-TASK-FOLDER-PREFIX-VALID-AND-PROJECTIONS, BRANCH-TASK-FOLDER-PREFIX-INVALID
/// // Contract: ScheduledTaskFolderPrefix admits canonical backslash-rooted ASCII folder prefixes and refuses traversal sequences.
/// // Arrange: valid "\\ChainTorrent\\Daemon" and traversal "\\ChainTorrent\\..".
/// // Act: construct both through ScheduledTaskFolderPrefix::try_new.
/// // Assert: valid candidate projects identically via as_str/as_bytes/Display and traversal fails with InvalidTaskFolderPrefix.
/// use adapter_lifecycle_scheduled_task::settings::{
///     ScheduledTaskFolderPrefix, ScheduledTaskFolderPrefixConstructorParams,
///     ScheduledTaskSettingsError,
/// };
///
/// // Arrange
/// let valid_params = ScheduledTaskFolderPrefixConstructorParams {
///     prefix: "\\ChainTorrent\\Daemon".to_owned(),
/// };
/// let invalid_params = ScheduledTaskFolderPrefixConstructorParams {
///     prefix: "\\ChainTorrent\\..".to_owned(),
/// };
///
/// // Act
/// let valid = ScheduledTaskFolderPrefix::try_new(valid_params)?;
/// let rejected = ScheduledTaskFolderPrefix::try_new(invalid_params);
///
/// // Assert
/// assert_eq!(valid.as_str(), "\\ChainTorrent\\Daemon");
/// assert_eq!(valid.as_bytes(), b"\\ChainTorrent\\Daemon");
/// assert_eq!(valid.to_string(), "\\ChainTorrent\\Daemon");
/// assert_eq!(
///     rejected,
///     Err(ScheduledTaskSettingsError::InvalidTaskFolderPrefix { byte_length: 16 })
/// );
/// # Ok::<(), ScheduledTaskSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScheduledTaskFolderPrefix {
    pub(super) prefix: String,
}

/// Constructor parameters for [`ScheduledTaskLockRoot::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScheduledTaskLockRootConstructorParams {
    /// Candidate local Windows drive-rooted lock directory path (`4..=240` bytes, `[A-Za-z]:\<subdir>...`).
    pub root: String,
}

/// Two-arm constructor return type for [`ScheduledTaskLockRoot::try_new`].
pub type ScheduledTaskLockRootTryNewReturn =
    Result<ScheduledTaskLockRoot, ScheduledTaskSettingsError>;

/// Validated local Windows drive-rooted lock directory path bounded to `4..=240` bytes.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IC-03@v2, BRANCH-LOCK-ROOT-VALID-AND-PROJECTIONS, BRANCH-LOCK-ROOT-INVALID
/// // Contract: ScheduledTaskLockRoot admits local drive subdirectory paths and refuses UNC paths.
/// // Arrange: valid "C:\\Users\\holder\\ChainTorrent\\locks" and UNC "\\\\server\\share\\locks".
/// // Act: construct both through ScheduledTaskLockRoot::try_new.
/// // Assert: valid path projects identically via as_str/as_bytes/Display and UNC fails with InvalidLockRoot.
/// use adapter_lifecycle_scheduled_task::settings::{
///     ScheduledTaskLockRoot, ScheduledTaskLockRootConstructorParams, ScheduledTaskSettingsError,
/// };
///
/// // Arrange
/// let valid_params = ScheduledTaskLockRootConstructorParams {
///     root: "C:\\Users\\holder\\ChainTorrent\\locks".to_owned(),
/// };
/// let unc_params = ScheduledTaskLockRootConstructorParams {
///     root: "\\\\server\\share\\locks".to_owned(),
/// };
///
/// // Act
/// let valid = ScheduledTaskLockRoot::try_new(valid_params)?;
/// let rejected = ScheduledTaskLockRoot::try_new(unc_params);
///
/// // Assert
/// assert_eq!(valid.as_str(), "C:\\Users\\holder\\ChainTorrent\\locks");
/// assert_eq!(valid.as_bytes(), b"C:\\Users\\holder\\ChainTorrent\\locks");
/// assert_eq!(valid.to_string(), "C:\\Users\\holder\\ChainTorrent\\locks");
/// assert_eq!(
///     rejected,
///     Err(ScheduledTaskSettingsError::InvalidLockRoot { byte_length: 20 })
/// );
/// # Ok::<(), ScheduledTaskSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScheduledTaskLockRoot {
    pub(super) root: String,
}

/// Validated holder-scoped configuration for `adapter-lifecycle-scheduled-task`.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-ADMIT-SUCCESS-WITH-DEFAULTS
/// // Contract: admit_scheduled_task_settings admits minimal required fields, populates fail-closed defaults, and exposes fixed Windows UserPersistent constants.
/// // Arrange: fieldless deps/params and minimal JSON object with schema_version "v1" and a valid lock_root.
/// // Act: call admit_scheduled_task_settings.
/// // Assert: fixed identity accessors match Windows UserPersistent ScheduledTask constants and omitted fields carry exact fail-closed defaults.
/// use adapter_lifecycle_scheduled_task::settings::{
///     DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS, DEFAULT_MAX_RETRY_ATTEMPTS,
///     DEFAULT_MAX_RETRY_BACKOFF_MILLIS, DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX,
///     DEFAULT_SCHEDULED_TASK_NAME, DEFAULT_SUPERVISOR_DEADLINE_MILLIS,
///     SCHEDULED_TASK_HOST_PLATFORM, SCHEDULED_TASK_LIFECYCLE_IDENTIFIER,
///     SCHEDULED_TASK_LOCK_SCOPE, SCHEDULED_TASK_PRIVILEGE_SCOPE,
///     ScheduledTaskSettingsAdmissionDeps, ScheduledTaskSettingsAdmissionParams,
///     ScheduledTaskSettingsError, ScheduledTaskSettingsSchemaVersion,
///     admit_scheduled_task_settings,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let deps = ScheduledTaskSettingsAdmissionDeps {};
/// let params = ScheduledTaskSettingsAdmissionParams {};
/// let payload = json!({
///     "schema_version": "v1",
///     "lock_root": "C:\\Users\\holder\\ChainTorrent\\locks"
/// });
///
/// // Act
/// let settings = admit_scheduled_task_settings(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(settings.lifecycle_identifier(), SCHEDULED_TASK_LIFECYCLE_IDENTIFIER);
/// assert_eq!(settings.host_platform(), SCHEDULED_TASK_HOST_PLATFORM);
/// assert_eq!(settings.privilege_scope(), SCHEDULED_TASK_PRIVILEGE_SCOPE);
/// assert_eq!(settings.lock_scope(), SCHEDULED_TASK_LOCK_SCOPE);
/// assert_eq!(settings.schema_version(), ScheduledTaskSettingsSchemaVersion::V1);
/// assert_eq!(settings.task_name().as_str(), DEFAULT_SCHEDULED_TASK_NAME);
/// assert_eq!(settings.task_folder_prefix().as_str(), DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX);
/// assert_eq!(settings.lock_root().as_str(), "C:\\Users\\holder\\ChainTorrent\\locks");
/// assert_eq!(settings.supervisor_deadline_millis(), DEFAULT_SUPERVISOR_DEADLINE_MILLIS);
/// assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
/// assert_eq!(settings.initial_retry_backoff_millis(), DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS);
/// assert_eq!(settings.max_retry_backoff_millis(), DEFAULT_MAX_RETRY_BACKOFF_MILLIS);
/// # Ok::<(), ScheduledTaskSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScheduledTaskLifecycleSettings {
    pub(super) schema_version: ScheduledTaskSettingsSchemaVersion,
    pub(super) task_name: LifecycleUnitName,
    pub(super) task_folder_prefix: ScheduledTaskFolderPrefix,
    pub(super) lock_root: ScheduledTaskLockRoot,
    pub(super) supervisor_deadline_millis: u64,
    pub(super) max_retry_attempts: u32,
    pub(super) initial_retry_backoff_millis: u64,
    pub(super) max_retry_backoff_millis: u64,
}

/// Fieldless dependency bag for [`super::admit_scheduled_task_settings`] (zero port collaborators).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledTaskSettingsAdmissionDeps {}

/// Fieldless parameter bag for [`super::admit_scheduled_task_settings`] (all bounds are compile-time constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledTaskSettingsAdmissionParams {}

/// Success return type alias for [`super::admit_scheduled_task_settings`].
pub type ScheduledTaskSettingsAdmissionSuccessReturn = ScheduledTaskLifecycleSettings;

/// Error return type alias for [`super::admit_scheduled_task_settings`].
pub type ScheduledTaskSettingsAdmissionErrorReturn = ScheduledTaskSettingsError;

/// Two-arm return type alias for [`super::admit_scheduled_task_settings`].
pub type ScheduledTaskSettingsAdmissionReturn =
    Result<ScheduledTaskSettingsAdmissionSuccessReturn, ScheduledTaskSettingsAdmissionErrorReturn>;

/// Function-pointer type alias for [`super::admit_scheduled_task_settings`].
pub type ScheduledTaskSettingsAdmissionFn = fn(
    &ScheduledTaskSettingsAdmissionDeps,
    ScheduledTaskSettingsAdmissionParams,
    serde_json::Value,
) -> ScheduledTaskSettingsAdmissionReturn;

/// Secret-free, uniquely owned, thread-safe pre-fold configuration refusal error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduledTaskSettingsError {
    /// Iterative traversal encountered JSON nesting depth strictly greater than [`MAX_SETTINGS_JSON_DEPTH`].
    DocumentExceedsMaxDepth {
        /// Nesting depth at which traversal aborted.
        actual_depth: usize,
        /// Configured nesting depth ceiling.
        max_depth: usize,
    },
    /// Iterative traversal visited strictly more than [`MAX_SETTINGS_JSON_NODES`] JSON nodes.
    DocumentExceedsMaxNodes {
        /// Node count at which traversal aborted.
        actual_nodes: usize,
        /// Configured JSON node ceiling.
        max_nodes: usize,
    },
    /// Iterative traversal accumulated a serialized JSON byte length strictly greater than [`MAX_SETTINGS_DOCUMENT_BYTES`].
    DocumentExceedsMaxBytes {
        /// Serialized byte count at which traversal aborted.
        actual_bytes: usize,
        /// Configured serialized byte ceiling.
        max_bytes: usize,
    },
    /// Bounded root JSON value was not a JSON object.
    DocumentNotObject,
    /// Top-level JSON object contained strictly more than [`MAX_SETTINGS_OBJECT_KEYS`] keys.
    ObjectExceedsMaxKeys {
        /// Actual top-level key count.
        actual_keys: usize,
        /// Configured top-level key ceiling.
        max_keys: usize,
    },
    /// Top-level JSON object contained a key not admitted by [`ScheduledTaskSettingsField::try_from_name`].
    UnknownField {
        /// First unrecognized top-level key in deterministic sorted order.
        field: String,
    },
    /// Required top-level field was absent from the JSON object.
    MissingRequiredField {
        /// Closed field identifier naming the missing required key.
        field: ScheduledTaskSettingsField,
    },
    /// Recognized top-level field carried a JSON value whose kind disagreed with its declared type.
    InvalidFieldType {
        /// Closed field identifier naming the mistyped key.
        field: ScheduledTaskSettingsField,
    },
    /// Boundary text admission failed to match any closed spelling in `domain`.
    UnknownIdentifierName {
        /// Closed domain whose spelling set rejected the input.
        domain: ScheduledTaskSettingsDomain,
        /// Unrecognized text spelling.
        unrecognized_name: String,
    },
    /// Boundary wire-code admission failed to match any closed wire code in `domain`.
    UnknownWireCode {
        /// Closed domain whose wire-code set rejected the input.
        domain: ScheduledTaskSettingsDomain,
        /// Unrecognized or reserved zero wire code.
        wire_code: u8,
    },
    /// Task name failed [`LifecycleUnitName::try_new`], preserving upstream [`LifecycleDeclarationError`] unchanged.
    InvalidTaskName(LifecycleDeclarationError),
    /// Candidate Windows Task Scheduler folder prefix violated syntax or length bounds.
    InvalidTaskFolderPrefix {
        /// Byte length of the rejected candidate prefix.
        byte_length: usize,
    },
    /// Candidate Windows local lock root path violated syntax or length bounds.
    InvalidLockRoot {
        /// Byte length of the rejected candidate lock root.
        byte_length: usize,
    },
    /// Supervisor deadline fell outside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`.
    SupervisorDeadlineOutOfBounds {
        /// Rejected supervisor deadline in milliseconds.
        supervisor_deadline_millis: u64,
        /// Inclusive minimum allowed deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed deadline in milliseconds.
        max_millis: u64,
    },
    /// Retry attempt count exceeded [`MAX_RETRY_ATTEMPTS`].
    RetryAttemptsOutOfBounds {
        /// Rejected unsigned retry attempt count.
        max_retry_attempts: u64,
        /// Inclusive maximum allowed retry attempt count.
        max_allowed: u32,
    },
    /// Retry backoff duration fell outside `MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS`.
    RetryBackoffOutOfBounds {
        /// Closed field identifier naming the out-of-bounds backoff key.
        field: ScheduledTaskSettingsField,
        /// Rejected backoff duration in milliseconds.
        backoff_millis: u64,
        /// Inclusive minimum allowed backoff in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed backoff in milliseconds.
        max_millis: u64,
    },
    /// `max_retry_backoff_millis` was strictly less than `initial_retry_backoff_millis`.
    BackoffRangeInverted {
        /// Admitted initial retry backoff in milliseconds.
        initial_retry_backoff_millis: u64,
        /// Admitted maximum retry backoff in milliseconds.
        max_retry_backoff_millis: u64,
    },
    /// `max_retry_backoff_millis` exceeded `supervisor_deadline_millis`.
    BackoffExceedsSupervisorDeadline {
        /// Admitted maximum retry backoff in milliseconds.
        max_retry_backoff_millis: u64,
        /// Admitted supervisor deadline in milliseconds.
        supervisor_deadline_millis: u64,
    },
}
