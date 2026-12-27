//! Public constants, closed wire-coded identifiers, validated settings object, four-slot admission types, and refusal error for [`super`].

use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, LifecyclePrivilegeScopeAdmission,
    MAX_LIFECYCLE_DEADLINE_MILLIS, MAX_LIFECYCLE_LEASE_TTL_MILLIS, MIN_LIFECYCLE_DEADLINE_MILLIS,
    MIN_LIFECYCLE_LEASE_TTL_MILLIS,
};

/// Fixed non-configurable lifecycle family member identifier for macOS `launchd`.
pub const LAUNCHD_MEMBER_IDENTIFIER: LifecycleIdentifier = LifecycleIdentifier::Launchd;

/// Fixed non-configurable host platform for macOS `launchd`.
pub const LAUNCHD_HOST_PLATFORM: LifecycleHostPlatform = LifecycleHostPlatform::MacOs;

/// Pre-parse byte ceiling for untrusted raw JSON byte slices and serialized `serde_json::Value` documents (`16_384`).
pub const MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES: usize = 16_384;

/// Maximum iterative JSON nesting depth admitted for untrusted settings documents (`4`).
pub const MAX_LAUNCHD_SETTINGS_JSON_DEPTH: usize = 4;

/// Maximum top-level JSON object key count admitted for untrusted settings documents (`16`).
pub const MAX_LAUNCHD_SETTINGS_OBJECT_KEYS: usize = 16;

/// Inclusive minimum byte length of a validated reverse-DNS `launchd` label namespace (`3`, e.g. `"a.b"`).
pub const MIN_LAUNCHD_LABEL_NAMESPACE_BYTES: usize = 3;

/// Inclusive maximum byte length of a validated reverse-DNS `launchd` label namespace (`48`).
pub const MAX_LAUNCHD_LABEL_NAMESPACE_BYTES: usize = 48;

/// Fail-closed default reverse-DNS `launchd` label namespace when `label_namespace` is omitted.
pub const DEFAULT_LAUNCHD_LABEL_NAMESPACE: &str = "org.chaintorrent.daemon";

/// Inclusive minimum byte length of a validated canonical POSIX root directory path (`2`, rejecting bare `"/"`).
pub const MIN_LAUNCHD_ROOT_PATH_BYTES: usize = 2;

/// Inclusive maximum byte length of a validated canonical POSIX root directory path (`512`).
pub const MAX_LAUNCHD_ROOT_PATH_BYTES: usize = 512;

/// Fail-closed default `launchd` property-list root directory when `plist_root` is omitted.
pub const DEFAULT_LAUNCHD_PLIST_ROOT: &str = "/Library/LaunchAgents";

/// Fail-closed default single-instance lock custody root directory when `lock_root` is omitted.
pub const DEFAULT_LAUNCHD_LOCK_ROOT: &str = "/var/run/chaintorrent/launchd/locks";

/// Inclusive minimum supervisor operation deadline in milliseconds (`500`).
pub const MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS: u64 = MIN_LIFECYCLE_DEADLINE_MILLIS;

/// Inclusive maximum supervisor operation deadline in milliseconds (`300_000`).
pub const MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS: u64 = MAX_LIFECYCLE_DEADLINE_MILLIS;

/// Fail-closed default supervisor operation deadline in milliseconds (`15_000`).
pub const DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS: u64 = 15_000;

/// Inclusive minimum single-instance lock lease TTL in milliseconds (`1_000`).
pub const MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS: u64 = MIN_LIFECYCLE_LEASE_TTL_MILLIS;

/// Inclusive maximum single-instance lock lease TTL in milliseconds (`86_400_000`).
pub const MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS: u64 = MAX_LIFECYCLE_LEASE_TTL_MILLIS;

/// Fail-closed default single-instance lock lease TTL in milliseconds (`30_000`).
pub const DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS: u64 = 30_000;

/// Fail-closed default settings schema version when `schema_version` is omitted.
pub const DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION: LaunchdSettingsSchemaVersion =
    LaunchdSettingsSchemaVersion::V1;

/// Fail-closed default `launchd` domain target when `domain_target` is omitted (least-authority LaunchAgent).
pub const DEFAULT_LAUNCHD_DOMAIN_TARGET: LaunchdDomainTarget = LaunchdDomainTarget::UserAgent;

/// Fail-closed default retry-backoff mode when `retry_backoff_mode` is omitted.
pub const DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE: LaunchdRetryBackoffMode =
    LaunchdRetryBackoffMode::BoundedExponential;

/// Inclusive minimum retry attempt budget (`0`).
pub const MIN_LAUNCHD_RETRY_MAX_ATTEMPTS: u32 = 0;

/// Inclusive maximum retry attempt budget (`8`).
pub const MAX_LAUNCHD_RETRY_MAX_ATTEMPTS: u32 = 8;

/// Fail-closed default retry attempt budget when `retry_backoff_mode` is `BoundedExponential` (`3`).
pub const DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS: u32 = 3;

/// Inclusive minimum retry backoff interval in milliseconds (`50`).
pub const MIN_LAUNCHD_RETRY_BACKOFF_MILLIS: u64 = 50;

/// Inclusive maximum retry backoff interval in milliseconds (`30_000`).
pub const MAX_LAUNCHD_RETRY_BACKOFF_MILLIS: u64 = 30_000;

/// Fail-closed default initial retry backoff interval in milliseconds (`250`).
pub const DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS: u64 = 250;

/// Fail-closed default maximum retry backoff interval in milliseconds (`5_000`).
pub const DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS: u64 = 5_000;

/// Closed identifier naming each wire-coded identifier domain in [`super`] for typed refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: LaunchdSettingsDomain maps all five domains to canonical spellings and nonzero wire codes 1..=5 that round-trip.
/// // Arrange: LaunchdSettingsDomain::ALL.
/// // Act: project name() and wire_code() and re-admit each member via try_from_name and try_from_wire_code.
/// // Assert: spellings and wire codes match 1..=5 and all admissions round-trip.
/// use adapter_lifecycle_launchd::settings::{LaunchdSettingsDomain, LaunchdSettingsError};
///
/// // Arrange
/// let all = LaunchdSettingsDomain::ALL;
///
/// // Act
/// let pairs: Vec<(&'static str, u8)> = all.iter().map(|d| (d.name(), d.wire_code())).collect();
///
/// // Assert
/// assert_eq!(
///     pairs,
///     vec![
///         ("domain", 1_u8),
///         ("schema_version", 2_u8),
///         ("domain_target", 3_u8),
///         ("retry_backoff_mode", 4_u8),
///         ("setting_field", 5_u8),
///     ]
/// );
/// for domain in all {
///     assert_eq!(LaunchdSettingsDomain::try_from_name(domain.name()), Ok(domain));
///     assert_eq!(LaunchdSettingsDomain::try_from_wire_code(domain.wire_code()), Ok(domain));
/// }
/// # Ok::<(), LaunchdSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdSettingsDomain {
    /// [`LaunchdSettingsDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// [`LaunchdSettingsSchemaVersion`] (`"schema_version"`, wire code `2_u8`).
    SchemaVersion,
    /// [`LaunchdDomainTarget`] (`"domain_target"`, wire code `3_u8`).
    DomainTarget,
    /// [`LaunchdRetryBackoffMode`] (`"retry_backoff_mode"`, wire code `4_u8`).
    RetryBackoffMode,
    /// [`LaunchdSettingField`] (`"setting_field"`, wire code `5_u8`).
    SettingField,
}

/// Closed additive JSON settings document schema version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdSettingsSchemaVersion {
    /// Initial schema version (`"v1"`, wire code `1_u8`).
    V1,
}

/// Closed macOS `launchd` domain target governing admitted privilege scopes.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-DOMAIN-TARGET-PRIVILEGE-MAPPING
/// // Contract: LaunchdDomainTarget maps each target to its exact LifecyclePrivilegeScopeAdmission and scope predicate.
/// // Arrange: LaunchdDomainTarget::UserAgent and both LifecyclePrivilegeScope variants.
/// // Act: query privilege_scope_admission and admits_privilege_scope.
/// // Assert: UserAgent maps to UserPersistentOnly and admits only UserPersistent.
/// use adapter_lifecycle_launchd::settings::LaunchdDomainTarget;
/// use lifecycle_port::declaration::{LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission};
///
/// // Arrange
/// let target = LaunchdDomainTarget::UserAgent;
///
/// // Act
/// let admission = target.privilege_scope_admission();
/// let admits_system = target.admits_privilege_scope(LifecyclePrivilegeScope::SystemElevated);
/// let admits_user = target.admits_privilege_scope(LifecyclePrivilegeScope::UserPersistent);
///
/// // Assert
/// assert_eq!(admission, LifecyclePrivilegeScopeAdmission::UserPersistentOnly);
/// assert!(!admits_system);
/// assert!(admits_user);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdDomainTarget {
    /// Elevated system LaunchDaemon domain (`"system_daemon"`, wire code `1_u8`).
    SystemDaemon,
    /// Unprivileged per-user LaunchAgent domain (`"user_agent"`, wire code `2_u8`).
    UserAgent,
    /// Both elevated system LaunchDaemon and per-user LaunchAgent domains (`"system_daemon_and_user_agent"`, wire code `3_u8`).
    SystemDaemonAndUserAgent,
}

/// Closed retry-backoff execution mode for transient `launchd` supervisor retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdRetryBackoffMode {
    /// Bounded exponential backoff retry schedule (`"bounded_exponential"`, wire code `1_u8`).
    BoundedExponential,
    /// Retries disabled (`"disabled"`, wire code `2_u8`).
    Disabled,
}

/// Closed identifier naming each of the `11` admitted top-level JSON configuration keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LaunchdSettingField {
    /// `"schema_version"` (wire code `1_u8`).
    SchemaVersion,
    /// `"domain_target"` (wire code `2_u8`).
    DomainTarget,
    /// `"label_namespace"` (wire code `3_u8`).
    LabelNamespace,
    /// `"plist_root"` (wire code `4_u8`).
    PlistRoot,
    /// `"lock_root"` (wire code `5_u8`).
    LockRoot,
    /// `"supervisor_deadline_millis"` (wire code `6_u8`).
    SupervisorDeadlineMillis,
    /// `"lock_lease_ttl_millis"` (wire code `7_u8`).
    LockLeaseTtlMillis,
    /// `"retry_backoff_mode"` (wire code `8_u8`).
    RetryBackoffMode,
    /// `"retry_max_attempts"` (wire code `9_u8`).
    RetryMaxAttempts,
    /// `"retry_initial_backoff_millis"` (wire code `10_u8`).
    RetryInitialBackoffMillis,
    /// `"retry_max_backoff_millis"` (wire code `11_u8`).
    RetryMaxBackoffMillis,
}

/// Validated, immutable, secret-free macOS `launchd` lifecycle adapter settings.
///
/// Constructed in production exclusively by [`super::admit_launchd_settings_value`] and
/// [`super::admit_launchd_settings_bytes`].
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-BYTES-DELEGATE-VALUE, BRANCH-VALUE-ADMIT-VALID
/// // Contract: admitting an empty JSON object materializes every declared fail-closed macOS launchd default.
/// // Arrange: fieldless bytes admission deps/params and empty JSON object bytes "{}".
/// // Act: call admit_launchd_settings_bytes.
/// // Assert: returns Ok with Launchd member identity, MacOs platform, UserAgent target, and declared default bounds.
/// use adapter_lifecycle_launchd::settings::{
///     AdmitLaunchdSettingsBytesDeps, AdmitLaunchdSettingsBytesParams,
///     DEFAULT_LAUNCHD_DOMAIN_TARGET, DEFAULT_LAUNCHD_LABEL_NAMESPACE,
///     DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS, DEFAULT_LAUNCHD_LOCK_ROOT,
///     DEFAULT_LAUNCHD_PLIST_ROOT, DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE,
///     DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS, DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS,
///     DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS, DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION,
///     DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS, LAUNCHD_HOST_PLATFORM,
///     LAUNCHD_MEMBER_IDENTIFIER, LaunchdSettingsError, admit_launchd_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AdmitLaunchdSettingsBytesDeps {};
/// let params = AdmitLaunchdSettingsBytesParams {};
///
/// // Act
/// let settings = admit_launchd_settings_bytes(&deps, params, b"{}")?;
///
/// // Assert
/// assert_eq!(settings.member_identifier(), LAUNCHD_MEMBER_IDENTIFIER);
/// assert_eq!(settings.host_platform(), LAUNCHD_HOST_PLATFORM);
/// assert_eq!(settings.schema_version(), DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION);
/// assert_eq!(settings.domain_target(), DEFAULT_LAUNCHD_DOMAIN_TARGET);
/// assert_eq!(settings.label_namespace(), DEFAULT_LAUNCHD_LABEL_NAMESPACE);
/// assert_eq!(settings.plist_root(), DEFAULT_LAUNCHD_PLIST_ROOT);
/// assert_eq!(settings.lock_root(), DEFAULT_LAUNCHD_LOCK_ROOT);
/// assert_eq!(settings.supervisor_deadline_millis(), DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS);
/// assert_eq!(settings.lock_lease_ttl_millis(), DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS);
/// assert_eq!(settings.retry_backoff_mode(), DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE);
/// assert_eq!(settings.retry_max_attempts(), DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS);
/// assert_eq!(settings.retry_initial_backoff_millis(), DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS);
/// assert_eq!(settings.retry_max_backoff_millis(), DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS);
/// # Ok::<(), LaunchdSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchdLifecycleSettings {
    schema_version: LaunchdSettingsSchemaVersion,
    domain_target: LaunchdDomainTarget,
    label_namespace: String,
    plist_root: String,
    lock_root: String,
    supervisor_deadline_millis: u64,
    lock_lease_ttl_millis: u64,
    retry_backoff_mode: LaunchdRetryBackoffMode,
    retry_max_attempts: u32,
    retry_initial_backoff_millis: u64,
    retry_max_backoff_millis: u64,
}

/// Internal validated field bundle used exclusively by admission in [`super`].
pub(super) struct ValidatedLaunchdSettingsFields {
    pub(super) schema_version: LaunchdSettingsSchemaVersion,
    pub(super) domain_target: LaunchdDomainTarget,
    pub(super) label_namespace: String,
    pub(super) plist_root: String,
    pub(super) lock_root: String,
    pub(super) supervisor_deadline_millis: u64,
    pub(super) lock_lease_ttl_millis: u64,
    pub(super) retry_backoff_mode: LaunchdRetryBackoffMode,
    pub(super) retry_max_attempts: u32,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_max_backoff_millis: u64,
}

impl LaunchdLifecycleSettings {
    /// Seals already-validated fields into an immutable [`LaunchdLifecycleSettings`].
    pub(super) fn from_validated(fields: ValidatedLaunchdSettingsFields) -> Self {
        Self {
            schema_version: fields.schema_version,
            domain_target: fields.domain_target,
            label_namespace: fields.label_namespace,
            plist_root: fields.plist_root,
            lock_root: fields.lock_root,
            supervisor_deadline_millis: fields.supervisor_deadline_millis,
            lock_lease_ttl_millis: fields.lock_lease_ttl_millis,
            retry_backoff_mode: fields.retry_backoff_mode,
            retry_max_attempts: fields.retry_max_attempts,
            retry_initial_backoff_millis: fields.retry_initial_backoff_millis,
            retry_max_backoff_millis: fields.retry_max_backoff_millis,
        }
    }

    /// Returns the fixed lifecycle family member identifier (`LifecycleIdentifier::Launchd`).
    #[must_use]
    pub const fn member_identifier(&self) -> LifecycleIdentifier {
        LAUNCHD_MEMBER_IDENTIFIER
    }

    /// Returns the fixed lifecycle host platform (`LifecycleHostPlatform::MacOs`).
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        LAUNCHD_HOST_PLATFORM
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> LaunchdSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the admitted macOS `launchd` domain target.
    #[must_use]
    pub const fn domain_target(&self) -> LaunchdDomainTarget {
        self.domain_target
    }

    /// Returns the `lifecycle_port::declaration` privilege-scope admission subset for [`Self::domain_target`].
    #[must_use]
    pub const fn privilege_scope_admission(&self) -> LifecyclePrivilegeScopeAdmission {
        self.domain_target.privilege_scope_admission()
    }

    /// Returns the validated reverse-DNS `launchd` label namespace.
    #[must_use]
    pub fn label_namespace(&self) -> &str {
        &self.label_namespace
    }

    /// Returns the validated canonical POSIX `launchd` plist root directory path.
    #[must_use]
    pub fn plist_root(&self) -> &str {
        &self.plist_root
    }

    /// Returns the validated canonical POSIX single-instance lock root directory path.
    #[must_use]
    pub fn lock_root(&self) -> &str {
        &self.lock_root
    }

    /// Returns the validated supervisor operation deadline in milliseconds.
    #[must_use]
    pub const fn supervisor_deadline_millis(&self) -> u64 {
        self.supervisor_deadline_millis
    }

    /// Returns the validated single-instance lock lease TTL in milliseconds.
    #[must_use]
    pub const fn lock_lease_ttl_millis(&self) -> u64 {
        self.lock_lease_ttl_millis
    }

    /// Returns the validated retry-backoff mode.
    #[must_use]
    pub const fn retry_backoff_mode(&self) -> LaunchdRetryBackoffMode {
        self.retry_backoff_mode
    }

    /// Returns the validated maximum retry attempt budget.
    #[must_use]
    pub const fn retry_max_attempts(&self) -> u32 {
        self.retry_max_attempts
    }

    /// Returns the validated initial retry backoff interval in milliseconds.
    #[must_use]
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Returns the validated maximum retry backoff interval in milliseconds.
    #[must_use]
    pub const fn retry_max_backoff_millis(&self) -> u64 {
        self.retry_max_backoff_millis
    }
}

/// Fieldless dependency slot for [`super::admit_launchd_settings_value`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitLaunchdSettingsValueDeps {}

/// Fieldless parameter slot for [`super::admit_launchd_settings_value`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitLaunchdSettingsValueParams {}

/// Two-arm return type for [`super::admit_launchd_settings_value`].
pub type AdmitLaunchdSettingsValueReturn = Result<LaunchdLifecycleSettings, LaunchdSettingsError>;

/// Function pointer alias for [`super::admit_launchd_settings_value`].
pub type AdmitLaunchdSettingsValueFn = fn(
    &AdmitLaunchdSettingsValueDeps,
    AdmitLaunchdSettingsValueParams,
    serde_json::Value,
) -> AdmitLaunchdSettingsValueReturn;

/// Fieldless dependency slot for [`super::admit_launchd_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitLaunchdSettingsBytesDeps {}

/// Fieldless parameter slot for [`super::admit_launchd_settings_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitLaunchdSettingsBytesParams {}

/// Two-arm return type for [`super::admit_launchd_settings_bytes`].
pub type AdmitLaunchdSettingsBytesReturn = Result<LaunchdLifecycleSettings, LaunchdSettingsError>;

/// Function pointer alias for [`super::admit_launchd_settings_bytes`].
pub type AdmitLaunchdSettingsBytesFn = fn(
    &AdmitLaunchdSettingsBytesDeps,
    AdmitLaunchdSettingsBytesParams,
    &[u8],
) -> AdmitLaunchdSettingsBytesReturn;

/// Secret-free, uniquely owned, thread-safe pre-fold configuration refusal for macOS `launchd` settings admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchdSettingsError {
    /// Boundary string spelling did not match any member of `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose closed set rejected the spelling.
        domain: LaunchdSettingsDomain,
        /// Unrecognized spelling supplied at the boundary.
        unrecognized_name: String,
    },
    /// Boundary wire code (`0_u8` or out-of-range) did not match any member of `domain`.
    UnknownWireCode {
        /// Identifier domain whose closed set rejected the wire code.
        domain: LaunchdSettingsDomain,
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// Raw or serialized JSON document byte count exceeded [`MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES`].
    DocumentExceedsMaximumBytes {
        /// Observed byte length exceeding the ceiling.
        actual_bytes: usize,
        /// Maximum admitted byte length.
        max_bytes: usize,
    },
    /// Raw configuration bytes were invalid UTF-8 or malformed JSON syntax.
    MalformedJsonDocument,
    /// Iterative JSON nesting depth exceeded [`MAX_LAUNCHD_SETTINGS_JSON_DEPTH`].
    DocumentExceedsMaximumDepth {
        /// Observed nesting depth exceeding the ceiling.
        actual_depth: usize,
        /// Maximum admitted nesting depth.
        max_depth: usize,
    },
    /// Root JSON document was not a JSON object.
    RootDocumentNotObject,
    /// Root JSON object exceeded [`MAX_LAUNCHD_SETTINGS_OBJECT_KEYS`] keys.
    DocumentExceedsMaximumKeys {
        /// Observed key count exceeding the ceiling.
        actual_keys: usize,
        /// Maximum admitted key count.
        max_keys: usize,
    },
    /// Root JSON object contained an unrecognized configuration key.
    UnknownSettingKey {
        /// Unrecognized top-level key name.
        key: String,
    },
    /// Recognized configuration key held a JSON value of the wrong type.
    InvalidFieldType {
        /// Typed configuration field whose JSON value had an invalid type.
        field: LaunchdSettingField,
    },
    /// Supplied `label_namespace` violated reverse-DNS syntax or length bounds.
    InvalidLabelNamespace {
        /// UTF-8 byte length of the rejected label namespace.
        byte_length: usize,
    },
    /// Supplied `plist_root` violated canonical POSIX absolute path syntax or length bounds.
    InvalidPlistRoot {
        /// UTF-8 byte length of the rejected plist root path.
        byte_length: usize,
    },
    /// Supplied `lock_root` violated canonical POSIX absolute path syntax or length bounds.
    InvalidLockRoot {
        /// UTF-8 byte length of the rejected lock root path.
        byte_length: usize,
    },
    /// Validated `plist_root` and `lock_root` coincided or nested one inside the other.
    CoincidingPlistAndLockRoots,
    /// Supplied `supervisor_deadline_millis` lay outside [`MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS`]..=[`MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS`].
    SupervisorDeadlineOutOfBounds {
        /// Rejected supervisor deadline in milliseconds.
        supervisor_deadline_millis: u64,
    },
    /// Supplied `lock_lease_ttl_millis` lay outside [`MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS`]..=[`MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS`].
    LockLeaseTtlOutOfBounds {
        /// Rejected lock lease TTL in milliseconds.
        lock_lease_ttl_millis: u64,
    },
    /// Supplied `retry_max_attempts` exceeded [`MAX_LAUNCHD_RETRY_MAX_ATTEMPTS`].
    RetryMaxAttemptsOutOfBounds {
        /// Rejected retry attempt budget.
        retry_max_attempts: u64,
    },
    /// `retry_backoff_mode` and `retry_max_attempts` were mutually inconsistent.
    InconsistentRetryModeAndAttempts {
        /// Admitted retry-backoff mode.
        mode: LaunchdRetryBackoffMode,
        /// Conflicting retry attempt count.
        retry_max_attempts: u32,
    },
    /// Initial or maximum retry backoff lay outside [`MIN_LAUNCHD_RETRY_BACKOFF_MILLIS`]..=[`MAX_LAUNCHD_RETRY_BACKOFF_MILLIS`].
    RetryBackoffOutOfBounds {
        /// Offending retry backoff field.
        field: LaunchdSettingField,
        /// Rejected backoff duration in milliseconds.
        backoff_millis: u64,
    },
    /// `retry_initial_backoff_millis` exceeded `retry_max_backoff_millis`.
    InvertedRetryBackoffBounds {
        /// Rejected initial retry backoff in milliseconds.
        initial_backoff_millis: u64,
        /// Rejected maximum retry backoff in milliseconds.
        max_backoff_millis: u64,
    },
    /// `retry_max_backoff_millis` exceeded `supervisor_deadline_millis`.
    RetryBackoffExceedsSupervisorDeadline {
        /// Rejected maximum retry backoff in milliseconds.
        max_backoff_millis: u64,
        /// Admitted supervisor deadline in milliseconds.
        supervisor_deadline_millis: u64,
    },
}
