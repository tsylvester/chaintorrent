//! Public constants, closed-set identifiers, validated settings record, admission signatures, and secret-free error types for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
    LifecyclePrivilegeScope, LifecycleRestartPolicy, LifecycleUnitName,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use serde_json::Value;

/// Closed admitted configuration document schema version (`"v1"`, `XA-01`).
pub const WINDOWS_SERVICE_SETTINGS_SCHEMA_VERSION: &str = "v1";

/// Fixed non-configurable family member identifier bound by every admitted settings instance (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_LIFECYCLE_MEMBER_IDENTIFIER: LifecycleIdentifier =
    LifecycleIdentifier::WindowsService;

/// Fixed non-configurable operating-system host platform bound by every admitted settings instance (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_LIFECYCLE_HOST_PLATFORM: LifecycleHostPlatform =
    LifecycleHostPlatform::Windows;

/// Fixed non-configurable privilege scope bound by every admitted settings instance (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_SCOPE: LifecyclePrivilegeScope =
    LifecyclePrivilegeScope::SystemElevated;

/// Fixed non-widening Windows SCM invariant forbidding `SERVICE_INTERACTIVE_PROCESS` (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP: bool = true;

/// Fixed non-widening Windows SCM invariant requiring quoted executable binary paths (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_REQUIRE_QUOTED_BINARY_PATH: bool = true;

/// Fixed non-widening Windows SCM invariant forbidding shell-wrapped command execution (`SI-06@v2`, `IC-03@v2`).
pub const WINDOWS_SERVICE_FORBID_SHELL_EXECUTION: bool = true;

/// Pre-parse raw JSON document ceiling (`16_384` bytes, `16 KiB`) enforced strictly before `serde_json::from_slice` (`XA-01`).
pub const MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES: usize = 16_384;

/// Inclusive maximum byte length of `service_name_prefix` (`32`), retaining headroom inside `MAX_LIFECYCLE_UNIT_NAME_BYTES` (`64`, `SI-06@v2`).
pub const MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES: usize = 32;

/// Default Windows SCM service name prefix (`"chaintorrent"`).
pub const DEFAULT_WINDOWS_SERVICE_NAME_PREFIX: &str = "chaintorrent";

/// Inclusive minimum byte length of a canonical Windows absolute lock root directory path (`4`, refusing bare drive roots).
pub const MIN_WINDOWS_LOCK_ROOT_BYTES: usize = 4;

/// Inclusive maximum byte length of a canonical Windows absolute lock root directory path (`200`, preserving headroom below `MAX_PATH`).
pub const MAX_WINDOWS_LOCK_ROOT_BYTES: usize = 200;

/// Default canonical Windows absolute directory for single-instance lock files (`r"C:\ProgramData\ChainTorrent\locks"`).
pub const DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR: &str = r"C:\ProgramData\ChainTorrent\locks";

/// Default single-instance lock lease TTL in milliseconds (`30_000`, `30 s`).
pub const DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS: u64 = 30_000;

/// Default supervisor call deadline in milliseconds (`10_000`, `10 s`).
pub const DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS: u64 = 10_000;

/// Inclusive minimum Windows SCM graceful shutdown interval in milliseconds (`500`).
pub const MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS: u64 = 500;

/// Inclusive maximum Windows SCM graceful shutdown interval in milliseconds (`60_000`).
pub const MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS: u64 = 60_000;

/// Default Windows SCM graceful shutdown interval in milliseconds (`5_000`, `5 s`).
pub const DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS: u64 = 5_000;

/// Inclusive maximum bounded retry attempts (`3`).
pub const MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS: u8 = 3;

/// Default retry attempts (`0`, fail-closed zero retries by default).
pub const DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS: u8 = 0;

/// Inclusive minimum retry backoff interval in milliseconds (`50`).
pub const MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS: u64 = 50;

/// Inclusive maximum retry backoff interval in milliseconds (`5_000`).
pub const MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS: u64 = 5_000;

/// Default initial retry backoff interval in milliseconds when retries are enabled (`100`).
pub const DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS: u64 = 100;

/// Default maximum retry backoff interval in milliseconds when retries are enabled (`1_000`).
pub const DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS: u64 = 1_000;

/// Closed identifier domain typing unknown-name and unknown-wire-code refusals without echoing untrusted text (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-WIRE-CODE-ADMIT-KNOWN
/// // Contract: WindowsServiceSettingsDomain maps all four variants to canonical spellings and nonzero wire codes 1..=4 that round-trip.
/// // Arrange: WindowsServiceSettingsDomain::ALL.
/// // Act: project name() and wire_code() and re-admit each variant through try_from_name and try_from_wire_code.
/// // Assert: spellings and wire codes match declarations and round-trip identically.
/// use adapter_lifecycle_windows_service::settings::WindowsServiceSettingsDomain;
///
/// // Arrange
/// let all = WindowsServiceSettingsDomain::ALL;
///
/// // Act
/// let projected: Vec<(&'static str, u8)> =
///     all.iter().map(|d| (d.name(), d.wire_code())).collect();
///
/// // Assert
/// assert_eq!(
///     projected,
///     vec![
///         ("domain", 1_u8),
///         ("schema_version", 2_u8),
///         ("setting_field", 3_u8),
///         ("value_kind", 4_u8),
///     ]
/// );
/// for item in all {
///     assert_eq!(
///         WindowsServiceSettingsDomain::try_from_name(item.name()),
///         Ok(item)
///     );
///     assert_eq!(
///         WindowsServiceSettingsDomain::try_from_wire_code(item.wire_code()),
///         Ok(item)
///     );
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsServiceSettingsDomain {
    /// [`WindowsServiceSettingsDomain`] itself (`"domain"`, `1_u8`).
    Domain,
    /// [`WindowsServiceSettingsSchemaVersion`] (`"schema_version"`, `2_u8`).
    SchemaVersion,
    /// [`WindowsServiceSettingsField`] (`"setting_field"`, `3_u8`).
    SettingField,
    /// [`WindowsServiceSettingsValueKind`] (`"value_kind"`, `4_u8`).
    ValueKind,
}

/// Closed configuration document schema version identifier (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsServiceSettingsSchemaVersion {
    /// Initial schema version (`"v1"`, `1_u8`).
    V1,
}

/// Closed identifier typing every admitted JSON key in `adapter-lifecycle-windows-service` settings documents (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsServiceSettingsField {
    /// `"schema_version"` (`1_u8`).
    SchemaVersion,
    /// `"service_name_prefix"` (`2_u8`).
    ServiceNamePrefix,
    /// `"lock_root_dir"` (`3_u8`).
    LockRootDir,
    /// `"allowed_lock_scopes"` (`4_u8`).
    AllowedLockScopes,
    /// `"default_restart_policy"` (`5_u8`).
    DefaultRestartPolicy,
    /// `"lock_lease_ttl_millis"` (`6_u8`).
    LockLeaseTtlMillis,
    /// `"supervisor_deadline_millis"` (`7_u8`).
    SupervisorDeadlineMillis,
    /// `"scm_shutdown_grace_millis"` (`8_u8`).
    ShutdownGraceMillis,
    /// `"max_retry_attempts"` (`9_u8`).
    MaxRetryAttempts,
    /// `"retry_base_backoff_millis"` (`10_u8`).
    RetryBaseBackoffMillis,
    /// `"retry_max_backoff_millis"` (`11_u8`).
    RetryMaxBackoffMillis,
}

/// Closed identifier typing expected JSON value shapes for boundary type refusals (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WindowsServiceSettingsValueKind {
    /// JSON object (`"object"`, `1_u8`).
    Object,
    /// JSON string (`"string"`, `2_u8`).
    String,
    /// Non-negative integer JSON number (`"unsigned_integer"`, `3_u8`).
    UnsignedInteger,
    /// JSON array of strings (`"string_array"`, `4_u8`).
    StringArray,
}

/// Validated, sealed Windows Service Control Manager lifecycle adapter configuration record (`XA-01`, `SI-06@v2`, `IC-03@v2`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsServiceLifecycleSettings {
    pub(super) schema_version: WindowsServiceSettingsSchemaVersion,
    pub(super) service_name_prefix: LifecycleUnitName,
    pub(super) lock_root_dir: String,
    pub(super) allowed_lock_scopes: BTreeSet<LifecycleLockScope>,
    pub(super) default_restart_policy: LifecycleRestartPolicy,
    pub(super) lock_lease_ttl_millis: u64,
    pub(super) supervisor_deadline_millis: u64,
    pub(super) scm_shutdown_grace_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) retry_base_backoff_millis: Option<u64>,
    pub(super) retry_max_backoff_millis: Option<u64>,
}

/// Unvalidated constructor parameters for [`WindowsServiceLifecycleSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsServiceLifecycleSettingsConstructorParams {
    /// Closed schema version identifier.
    pub schema_version: WindowsServiceSettingsSchemaVersion,
    /// Candidate Windows SCM service-name prefix (validated to `1..=32` bytes via [`LifecycleUnitName`]).
    pub service_name_prefix: String,
    /// Canonical Windows absolute lock root directory path.
    pub lock_root_dir: String,
    /// Non-empty set of admitted [`LifecycleLockScope`] values.
    pub allowed_lock_scopes: BTreeSet<LifecycleLockScope>,
    /// Default daemon restart policy.
    pub default_restart_policy: LifecycleRestartPolicy,
    /// Single-instance lock lease TTL in milliseconds.
    pub lock_lease_ttl_millis: u64,
    /// Supervisor IPC call deadline in milliseconds.
    pub supervisor_deadline_millis: u64,
    /// Graceful Windows SCM stop interval in milliseconds.
    pub scm_shutdown_grace_millis: u64,
    /// Bounded retry attempt count (`0..=3`).
    pub max_retry_attempts: u8,
    /// Initial retry backoff in milliseconds (present iff `max_retry_attempts > 0`).
    pub retry_base_backoff_millis: Option<u64>,
    /// Maximum retry backoff in milliseconds (present iff `max_retry_attempts > 0`).
    pub retry_max_backoff_millis: Option<u64>,
}

/// Fieldless collaborator slot for [`super::admit_windows_service_lifecycle_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitWindowsServiceLifecycleSettingsDeps {}

/// Fieldless parameter slot for [`super::admit_windows_service_lifecycle_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitWindowsServiceLifecycleSettingsParams {}

/// Fieldless collaborator slot for [`super::admit_windows_service_lifecycle_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitWindowsServiceLifecycleSettingsBytesDeps {}

/// Fieldless parameter slot for [`super::admit_windows_service_lifecycle_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitWindowsServiceLifecycleSettingsBytesParams {}

/// Two-arm boundary admission outcome for [`WindowsServiceLifecycleSettings`].
pub type WindowsServiceLifecycleSettingsReturn =
    Result<WindowsServiceLifecycleSettings, WindowsServiceLifecycleSettingsError>;

/// Two-arm boundary admission outcome for [`WindowsServiceSettingsDomain`].
pub type WindowsServiceSettingsDomainAdmissionReturn =
    Result<WindowsServiceSettingsDomain, WindowsServiceLifecycleSettingsError>;

/// Two-arm boundary admission outcome for [`WindowsServiceSettingsSchemaVersion`].
pub type WindowsServiceSettingsSchemaVersionAdmissionReturn =
    Result<WindowsServiceSettingsSchemaVersion, WindowsServiceLifecycleSettingsError>;

/// Two-arm boundary admission outcome for [`WindowsServiceSettingsField`].
pub type WindowsServiceSettingsFieldAdmissionReturn =
    Result<WindowsServiceSettingsField, WindowsServiceLifecycleSettingsError>;

/// Two-arm boundary admission outcome for [`WindowsServiceSettingsValueKind`].
pub type WindowsServiceSettingsValueKindAdmissionReturn =
    Result<WindowsServiceSettingsValueKind, WindowsServiceLifecycleSettingsError>;

/// Function pointer alias matching [`super::admit_windows_service_lifecycle_settings`].
pub type AdmitWindowsServiceLifecycleSettingsFn = fn(
    &AdmitWindowsServiceLifecycleSettingsDeps,
    AdmitWindowsServiceLifecycleSettingsParams,
    &Value,
) -> WindowsServiceLifecycleSettingsReturn;

/// Function pointer alias matching [`super::admit_windows_service_lifecycle_settings_bytes`].
pub type AdmitWindowsServiceLifecycleSettingsBytesFn = fn(
    &AdmitWindowsServiceLifecycleSettingsBytesDeps,
    AdmitWindowsServiceLifecycleSettingsBytesParams,
    &[u8],
) -> WindowsServiceLifecycleSettingsReturn;

/// Distinct pre-fold, secret-free, uniquely owned, thread-safe configuration refusal error (`XA-01`, `SI-06@v2`, `IC-03@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsServiceLifecycleSettingsError {
    /// Raw settings byte buffer was empty.
    EmptySettingsDocument,
    /// Raw settings byte buffer exceeded [`MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES`] before JSON parsing.
    SettingsDocumentExceedsMaximum {
        /// Actual untrusted byte length.
        actual_bytes: usize,
        /// Hard pre-parse byte ceiling.
        max_bytes: usize,
    },
    /// Bounded raw byte buffer was not valid UTF-8 JSON syntax.
    MalformedJsonDocument,
    /// Top-level JSON document was not an object.
    RootMustBeJsonObject,
    /// Untrusted text spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed domain whose spelling set rejected the input.
        domain: WindowsServiceSettingsDomain,
    },
    /// Untrusted wire code did not match any closed nonzero variant in `domain`.
    UnknownWireCode {
        /// Closed domain whose wire-code set rejected the input.
        domain: WindowsServiceSettingsDomain,
        /// Rejected wire code byte.
        wire_code: u8,
    },
    /// Mandatory JSON setting field was omitted.
    MissingRequiredField {
        /// Missing required setting field.
        field: WindowsServiceSettingsField,
    },
    /// Present JSON setting field carried an unexpected JSON value kind.
    InvalidFieldType {
        /// Offending setting field.
        field: WindowsServiceSettingsField,
        /// Expected JSON value kind.
        expected: WindowsServiceSettingsValueKind,
    },
    /// Present JSON number was negative, fractional, or overflowed its exact Rust integer width.
    IntegerOutOfTypeRange {
        /// Offending unsigned-integer setting field.
        field: WindowsServiceSettingsField,
    },
    /// Array-valued lock-scope field repeated a canonical scope spelling.
    DuplicateListEntry {
        /// Array-valued setting field containing the duplicate.
        field: WindowsServiceSettingsField,
    },
    /// Validated [`LifecycleUnitName`] exceeded [`MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES`].
    ServiceNamePrefixExceedsMaximum {
        /// Actual byte length of the service-name prefix.
        actual_bytes: usize,
        /// Maximum admitted service-name prefix byte length.
        max_bytes: usize,
    },
    /// Windows lock root directory path violated canonical absolute path, character, or reserved DOS device rules.
    InvalidWindowsLockRootPath,
    /// Admitted lock scope set was empty.
    EmptyAllowedLockScopes,
    /// `lock_lease_ttl_millis` fell outside upstream [`lifecycle_port::declaration`] lease bounds.
    LockLeaseTtlOutOfRange {
        /// Supplied lease TTL in milliseconds.
        millis: u64,
        /// Inclusive minimum allowed lease TTL in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed lease TTL in milliseconds.
        max_millis: u64,
    },
    /// `supervisor_deadline_millis` fell outside upstream [`lifecycle_port::declaration`] deadline bounds.
    SupervisorDeadlineOutOfRange {
        /// Supplied supervisor deadline in milliseconds.
        millis: u64,
        /// Inclusive minimum allowed deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed deadline in milliseconds.
        max_millis: u64,
    },
    /// `scm_shutdown_grace_millis` fell outside `MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS..=MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS`.
    ShutdownGraceOutOfRange {
        /// Supplied graceful shutdown interval in milliseconds.
        millis: u64,
        /// Inclusive minimum allowed graceful shutdown interval in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed graceful shutdown interval in milliseconds.
        max_millis: u64,
    },
    /// `scm_shutdown_grace_millis` exceeded `supervisor_deadline_millis`.
    ShutdownGraceExceedsSupervisorDeadline {
        /// Supplied graceful shutdown interval in milliseconds.
        grace_millis: u64,
        /// Configured outer supervisor deadline in milliseconds.
        deadline_millis: u64,
    },
    /// `max_retry_attempts` exceeded [`MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS`].
    RetryAttemptsOutOfRange {
        /// Supplied retry attempt count.
        attempts: u8,
        /// Inclusive maximum retry attempt count.
        max_attempts: u8,
    },
    /// Retry backoff was configured while `max_retry_attempts == 0`.
    UnexpectedRetryBackoffWithoutRetries,
    /// Retry backoff bound was omitted while `max_retry_attempts > 0`.
    MissingRetryBackoffForRetries {
        /// Missing retry backoff field.
        field: WindowsServiceSettingsField,
    },
    /// `retry_base_backoff_millis` fell outside `MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS..=MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS`.
    RetryBaseBackoffOutOfRange {
        /// Supplied base backoff in milliseconds.
        millis: u64,
        /// Inclusive minimum allowed backoff in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed backoff in milliseconds.
        max_millis: u64,
    },
    /// `retry_max_backoff_millis` fell outside `MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS..=MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS`.
    RetryMaxBackoffOutOfRange {
        /// Supplied maximum backoff in milliseconds.
        millis: u64,
        /// Inclusive minimum allowed backoff in milliseconds.
        min_millis: u64,
        /// Inclusive maximum allowed backoff in milliseconds.
        max_millis: u64,
    },
    /// `retry_max_backoff_millis` was strictly less than `retry_base_backoff_millis`.
    RetryMaxBackoffPrecedesBase {
        /// Configured initial backoff in milliseconds.
        base_millis: u64,
        /// Configured maximum backoff in milliseconds.
        max_millis: u64,
    },
    /// `retry_max_backoff_millis` exceeded `supervisor_deadline_millis`.
    RetryMaxBackoffExceedsSupervisorDeadline {
        /// Configured maximum retry backoff in milliseconds.
        max_backoff_millis: u64,
        /// Configured supervisor call deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Upstream [`lifecycle_port::declaration`] refusal preserved unchanged via [`std::error::Error::source`].
    Declaration(LifecycleDeclarationError),
}

/// Persisted minimal regression fixture replayed ahead of seeded generation in unit tests and the `settings` fuzz target (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsServiceLifecycleSettingsRegressionCase {
    /// Human-readable regression fixture label.
    pub label: String,
    /// Raw untrusted settings bytes replayed against [`super::admit_windows_service_lifecycle_settings_bytes`].
    pub raw_bytes: Vec<u8>,
    /// Exact expected whole-error refusal.
    pub expected_error: WindowsServiceLifecycleSettingsError,
}

/// Named `proptest` strategy alias generating valid [`WindowsServiceLifecycleSettingsConstructorParams`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type WindowsServiceLifecycleSettingsParamsStrategy =
    BoxedStrategy<WindowsServiceLifecycleSettingsConstructorParams>;

/// Named `proptest` strategy alias generating malformed raw settings byte slices for shrinking and fuzz seeding.
#[cfg(any(test, feature = "test-support"))]
pub type WindowsServiceLifecycleSettingsBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` strategy alias generating malformed `serde_json::Value` documents for shrinking and fuzz seeding.
#[cfg(any(test, feature = "test-support"))]
pub type WindowsServiceLifecycleSettingsJsonStrategy = BoxedStrategy<Value>;
