//! Public constants, closed classifiers, operational value objects, parameter structs, and pre-fold configuration refusal error for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use redirect_port::declaration::{
    MAX_PASSTHROUGH_SCOPE_COUNT, MAX_REDIRECT_LOOPBACK_PORT, MIN_REDIRECT_LOOPBACK_PORT,
    RedirectBackupPolicy, RedirectDeclarationError, RedirectLoopbackPort, RedirectPassthroughCount,
    RedirectScope, RedirectTargetBindingKind,
};

/// Declared configuration document schema version (`1_u16`).
pub const NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1: u16 = 1_u16;

/// Pre-parse UTF-8 byte ceiling enforced on untrusted JSON byte slices (`16_384_usize`).
pub const MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES: usize = 16_384_usize;

/// Maximum JSON container nesting depth enforced ahead of field narrowing (`4_usize`).
pub const MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH: usize = 4_usize;

/// Minimum UTF-8 byte length on holder-scoped `.npmrc` root prefixes (`1_usize`).
pub const MIN_NPMRC_PATH_BYTES: usize = 1_usize;

/// Maximum UTF-8 byte length on holder-scoped `.npmrc` root prefixes (`4_096_usize`).
pub const MAX_NPMRC_PATH_BYTES: usize = 4_096_usize;

/// Minimum admitted `.npmrc` read/write byte ceiling (`1_024_u64`).
pub const MIN_NPMRC_FILE_BYTES: u64 = 1_024_u64;

/// Maximum admitted `.npmrc` read/write byte ceiling (`1_048_576_u64`).
pub const MAX_NPMRC_FILE_BYTES: u64 = 1_048_576_u64;

/// Shipped default `.npmrc` read/write byte ceiling (`262_144_u64`).
pub const DEFAULT_MAX_NPMRC_FILE_BYTES: u64 = 262_144_u64;

/// Shipped default minimum unprivileged loopback port (`1_024_u16`).
pub const DEFAULT_MIN_LOOPBACK_PORT: u16 = MIN_REDIRECT_LOOPBACK_PORT;

/// Shipped default maximum unprivileged loopback port (`65_535_u16`).
pub const DEFAULT_MAX_LOOPBACK_PORT: u16 = MAX_REDIRECT_LOOPBACK_PORT;

/// Shipped default backup drift policy (`RedirectBackupPolicy::FailClosedOnConfigDrift`).
pub const DEFAULT_BACKUP_POLICY: RedirectBackupPolicy =
    RedirectBackupPolicy::FailClosedOnConfigDrift;

/// Shipped default maximum preserved scoped and private passthrough registry count (`256_u16`).
pub const DEFAULT_MAX_PASSTHROUGH_SCOPES: u16 = MAX_PASSTHROUGH_SCOPE_COUNT;

/// Minimum admitted process-boundary call deadline in milliseconds (`100_u64`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100_u64;

/// Maximum admitted process-boundary call deadline in milliseconds (`60_000_u64`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 60_000_u64;

/// Shipped default `BackupAndApply` call deadline in milliseconds (`5_000_u64`).
pub const DEFAULT_APPLY_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Shipped default `CompensateRestore` call deadline in milliseconds (`5_000_u64`).
pub const DEFAULT_RESTORE_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Shipped default `FinalizeRedirect` call deadline in milliseconds (`2_000_u64`).
pub const DEFAULT_FINALIZE_DEADLINE_MILLIS: u64 = 2_000_u64;

/// Shipped default `observe_settlement` call deadline in milliseconds (`2_000_u64`).
pub const DEFAULT_OBSERVE_DEADLINE_MILLIS: u64 = 2_000_u64;

/// Closed classifier explaining why a holder-scoped `.npmrc` root prefix fails boundary admission without echoing untrusted path content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmrcPathRefusalReason {
    /// Candidate root prefix is empty (`"empty"`).
    Empty,
    /// Candidate root prefix exceeds `MAX_NPMRC_PATH_BYTES` (`"exceeds_max_bytes"`).
    ExceedsMaxBytes,
    /// Candidate root prefix contains an embedded NUL byte (`"contains_nul_byte"`).
    ContainsNulByte,
    /// Candidate root prefix is neither an absolute POSIX nor Windows path (`"not_absolute"`).
    NotAbsolute,
    /// Candidate root prefix contains a `..` parent-directory traversal segment (`"contains_parent_traversal"`).
    ContainsParentTraversal,
}

/// Closed identifier typing every declared configuration key in [`NpmRedirectSettingsError`] refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-SETTINGS-CLASSIFIER-ORDER-AND-NAME
/// // Contract: NpmRedirectSettingsField::ALL is strictly ascending under Ord and maps each variant to its distinct JSON key spelling.
/// // Arrange: NpmRedirectSettingsField::ALL.
/// // Act: inspect adjacent pairs and canonical spellings.
/// // Assert: adjacent variants increase strictly and SchemaVersion/ObserveDeadlineMillis map to expected spellings.
/// use adapter_redirect_npm::settings::NpmRedirectSettingsField;
///
/// // Arrange
/// let all = NpmRedirectSettingsField::ALL;
///
/// // Act
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let first_name = NpmRedirectSettingsField::SchemaVersion.name();
/// let last_name = NpmRedirectSettingsField::ObserveDeadlineMillis.name();
///
/// // Assert
/// assert!(strictly_ascending);
/// assert_eq!(first_name, "schema_version");
/// assert_eq!(last_name, "observe_deadline_millis");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmRedirectSettingsField {
    /// Configuration schema version (`"schema_version"`).
    SchemaVersion,
    /// Admitted redirect scopes (`"allowed_scopes"`).
    AllowedScopes,
    /// Admitted target binding kinds (`"allowed_target_bindings"`).
    AllowedTargetBindings,
    /// Holder-scoped user `.npmrc` root prefix (`"user_npmrc_root_prefix"`).
    UserNpmrcRootPrefix,
    /// Holder-scoped project/workspace root prefix (`"workspace_root_prefix"`).
    WorkspaceRootPrefix,
    /// Maximum `.npmrc` file byte ceiling (`"max_npmrc_file_bytes"`).
    MaxNpmrcFileBytes,
    /// Minimum unprivileged loopback port (`"min_loopback_port"`).
    MinLoopbackPort,
    /// Maximum unprivileged loopback port (`"max_loopback_port"`).
    MaxLoopbackPort,
    /// Default backup drift policy (`"default_backup_policy"`).
    DefaultBackupPolicy,
    /// Admitted backup drift policies (`"allowed_backup_policies"`).
    AllowedBackupPolicies,
    /// Maximum preserved scoped/private passthrough rules (`"max_passthrough_scopes"`).
    MaxPassthroughScopes,
    /// `BackupAndApply` deadline in milliseconds (`"apply_deadline_millis"`).
    ApplyDeadlineMillis,
    /// `CompensateRestore` deadline in milliseconds (`"restore_deadline_millis"`).
    RestoreDeadlineMillis,
    /// `FinalizeRedirect` deadline in milliseconds (`"finalize_deadline_millis"`).
    FinalizeDeadlineMillis,
    /// `observe_settlement` deadline in milliseconds (`"observe_deadline_millis"`).
    ObserveDeadlineMillis,
}

/// Closed identifier typing expected JSON value kinds in [`NpmRedirectSettingsError::InvalidFieldType`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NpmRedirectJsonValueKind {
    /// JSON string (`"string"`).
    String,
    /// JSON array of strings (`"string_array"`).
    StringArray,
    /// Bounded unsigned JSON integer (`"unsigned_integer"`).
    UnsignedInteger,
}

/// Constructor input parameters for [`NpmrcTargetBounds::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmrcTargetBoundsParams {
    /// Admitted `redirect-port` scopes.
    pub allowed_scopes: BTreeSet<RedirectScope>,
    /// Admitted `redirect-port` target binding kinds.
    pub allowed_target_bindings: BTreeSet<RedirectTargetBindingKind>,
    /// Optional holder-scoped root prefix for `UserConfig` `.npmrc` targets.
    pub user_npmrc_root_prefix: Option<String>,
    /// Optional holder-scoped root prefix for `DirectoryRootCommitted` `.npmrc` targets.
    pub workspace_root_prefix: Option<String>,
    /// Maximum `.npmrc` file byte ceiling (`MIN_NPMRC_FILE_BYTES..=MAX_NPMRC_FILE_BYTES`).
    pub max_npmrc_file_bytes: u64,
}

/// Validated holder-scoped `.npmrc` target bounds (`SI-07`, `IC-06`, `XA-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmrcTargetBounds {
    pub(super) allowed_scopes: BTreeSet<RedirectScope>,
    pub(super) allowed_target_bindings: BTreeSet<RedirectTargetBindingKind>,
    pub(super) user_npmrc_root_prefix: Option<String>,
    pub(super) workspace_root_prefix: Option<String>,
    pub(super) max_npmrc_file_bytes: u64,
}

/// Two-arm outcome returned by [`NpmrcTargetBounds::try_new`].
pub type NpmrcTargetBoundsReturn = Result<NpmrcTargetBounds, NpmRedirectSettingsError>;

/// Constructor input parameters for [`NpmLoopbackPortBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpmLoopbackPortBoundsParams {
    /// Inclusive minimum unprivileged loopback port.
    pub min_port: RedirectLoopbackPort,
    /// Inclusive maximum unprivileged loopback port.
    pub max_port: RedirectLoopbackPort,
}

/// Validated inclusive unprivileged loopback port bounds (`SI-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpmLoopbackPortBounds {
    pub(super) min_port: RedirectLoopbackPort,
    pub(super) max_port: RedirectLoopbackPort,
}

/// Two-arm outcome returned by [`NpmLoopbackPortBounds::try_new`].
pub type NpmLoopbackPortBoundsReturn = Result<NpmLoopbackPortBounds, NpmRedirectSettingsError>;

/// Constructor input parameters for [`NpmBackupAndPassthroughBounds::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmBackupAndPassthroughBoundsParams {
    /// Default backup drift policy (must be present in `allowed_backup_policies`).
    pub default_backup_policy: RedirectBackupPolicy,
    /// Non-empty set of admitted backup drift policies.
    pub allowed_backup_policies: BTreeSet<RedirectBackupPolicy>,
    /// Maximum preserved scoped/private passthrough rule count.
    pub max_passthrough_scopes: RedirectPassthroughCount,
}

/// Validated backup drift policy and scoped/private passthrough registry bounds (`SI-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmBackupAndPassthroughBounds {
    pub(super) default_backup_policy: RedirectBackupPolicy,
    pub(super) allowed_backup_policies: BTreeSet<RedirectBackupPolicy>,
    pub(super) max_passthrough_scopes: RedirectPassthroughCount,
}

/// Two-arm outcome returned by [`NpmBackupAndPassthroughBounds::try_new`].
pub type NpmBackupAndPassthroughBoundsReturn =
    Result<NpmBackupAndPassthroughBounds, NpmRedirectSettingsError>;

/// Constructor input parameters for [`NpmRedirectCallDeadlines::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpmRedirectCallDeadlinesParams {
    /// `BackupAndApply` deadline in milliseconds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
    pub apply_deadline_millis: u64,
    /// `CompensateRestore` deadline in milliseconds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
    pub restore_deadline_millis: u64,
    /// `FinalizeRedirect` deadline in milliseconds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
    pub finalize_deadline_millis: u64,
    /// `observe_settlement` deadline in milliseconds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
    pub observe_deadline_millis: u64,
}

/// Validated process-boundary call deadlines for `adapter-redirect-npm` (`XA-01`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpmRedirectCallDeadlines {
    pub(super) apply_deadline_millis: u64,
    pub(super) restore_deadline_millis: u64,
    pub(super) finalize_deadline_millis: u64,
    pub(super) observe_deadline_millis: u64,
}

/// Two-arm outcome returned by [`NpmRedirectCallDeadlines::try_new`].
pub type NpmRedirectCallDeadlinesReturn =
    Result<NpmRedirectCallDeadlines, NpmRedirectSettingsError>;

/// Constructor input parameters for [`NpmRedirectSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmRedirectSettingsParams {
    /// Declared schema version (must equal `NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1`).
    pub schema_version: u16,
    /// Holder-scoped `.npmrc` target bounds parameters.
    pub target_bounds: NpmrcTargetBoundsParams,
    /// Unprivileged loopback port bounds parameters.
    pub loopback_port_bounds: NpmLoopbackPortBoundsParams,
    /// Backup policy and passthrough bounds parameters.
    pub backup_and_passthrough: NpmBackupAndPassthroughBoundsParams,
    /// Process-boundary call deadlines parameters.
    pub call_deadlines: NpmRedirectCallDeadlinesParams,
}

/// Validated immutable operational configuration for `adapter-redirect-npm` (`XA-01`, `SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, SI-07, IC-06, BRANCH-SETTINGS-BYTES-DELEGATES-VALUE, BRANCH-SETTINGS-VALUE-APPLIES-DEFAULTS-AND-DELEGATES
/// // Contract: admit_npm_redirect_settings_bytes narrows valid JSON with explicit root prefixes into NpmRedirectSettings with shipped defaults.
/// // Arrange: a minimal v1 JSON document declaring both holder-scoped root prefixes.
/// // Act: invoke admit_npm_redirect_settings_bytes on the raw UTF-8 JSON bytes.
/// // Assert: admission succeeds with schema_version 1, shipped default file bytes, and admitted user/project bindings.
/// use adapter_redirect_npm::settings::{
///     DEFAULT_MAX_NPMRC_FILE_BYTES, NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1,
///     NpmRedirectSettingsError, admit_npm_redirect_settings_bytes,
/// };
/// use redirect_port::declaration::{RedirectScope, RedirectTargetBindingKind};
///
/// // Arrange
/// let raw_json = br#"{"schema_version":1,"user_npmrc_root_prefix":"/home/alice","workspace_root_prefix":"/workspaces/app"}"#;
///
/// // Act
/// let settings = admit_npm_redirect_settings_bytes(raw_json)?;
///
/// // Assert
/// assert_eq!(settings.schema_version(), NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1);
/// assert_eq!(settings.target_bounds().max_npmrc_file_bytes(), DEFAULT_MAX_NPMRC_FILE_BYTES);
/// assert!(settings.target_bounds().admits_scope_and_binding(
///     RedirectScope::User,
///     RedirectTargetBindingKind::UserConfig,
/// ));
/// # Ok::<(), NpmRedirectSettingsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmRedirectSettings {
    pub(super) schema_version: u16,
    pub(super) target_bounds: NpmrcTargetBounds,
    pub(super) loopback_port_bounds: NpmLoopbackPortBounds,
    pub(super) backup_and_passthrough: NpmBackupAndPassthroughBounds,
    pub(super) call_deadlines: NpmRedirectCallDeadlines,
}

/// Two-arm outcome returned by [`NpmRedirectSettings::try_new`], [`super::admit_npm_redirect_settings_bytes`], and [`super::admit_npm_redirect_settings_value`].
pub type NpmRedirectSettingsReturn = Result<NpmRedirectSettings, NpmRedirectSettingsError>;

/// Distinct pre-fold configuration refusal error for `adapter-redirect-npm` (`XA-01`, `SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NpmRedirectSettingsError {
    /// Upstream `redirect-port` declaration admission refusal preserved unchanged.
    RedirectDeclaration(RedirectDeclarationError),
    /// Raw JSON document exceeded `MAX_NPM_REDIRECT_SETTINGS_JSON_BYTES`.
    DocumentTooLarge {
        /// Actual byte length of the untrusted input.
        actual_bytes: usize,
        /// Maximum admitted byte length.
        max_bytes: usize,
    },
    /// Raw JSON document was not valid UTF-8.
    InvalidUtf8Document,
    /// UTF-8 document failed `serde_json` syntax parsing.
    InvalidJsonSyntax {
        /// Secret-free syntax diagnostic message from `serde_json`.
        message: String,
    },
    /// Parsed `serde_json::Value` exceeded `MAX_NPM_REDIRECT_SETTINGS_JSON_DEPTH`.
    JsonDepthExceeded {
        /// Maximum admitted container nesting depth.
        max_depth: usize,
    },
    /// Top-level JSON document was not a JSON object.
    RootMustBeJsonObject,
    /// Declared `schema_version` was not `NPM_REDIRECT_SETTINGS_SCHEMA_VERSION_V1`.
    UnsupportedSchemaVersion {
        /// Supplied schema version.
        actual_version: u64,
        /// Supported schema version (`1_u16`).
        supported_version: u16,
    },
    /// Root JSON object contained an unrecognized configuration key.
    UnknownField {
        /// Unrecognized field name.
        field_name: String,
    },
    /// Required `schema_version` was missing or a declared field did not match its expected JSON type.
    InvalidFieldType {
        /// Offending configuration field.
        field: NpmRedirectSettingsField,
        /// Expected JSON value kind.
        expected_kind: NpmRedirectJsonValueKind,
    },
    /// An admitted closed-set field was empty.
    EmptyAllowedSet {
        /// Offending closed-set configuration field.
        field: NpmRedirectSettingsField,
    },
    /// An admitted [`RedirectScope`] was incompatible with every admitted [`RedirectTargetBindingKind`].
    IncompatibleScopeAndTargetBindings {
        /// Unreachable redirect scope.
        scope: RedirectScope,
    },
    /// An admitted [`RedirectTargetBindingKind`] lacked its required holder-scoped root prefix.
    MissingRequiredRootPrefix {
        /// Binding kind lacking its root prefix.
        binding_kind: RedirectTargetBindingKind,
    },
    /// A supplied holder-scoped `.npmrc` root prefix failed syntax or traversal-confinement validation.
    InvalidRootPrefix {
        /// Offending root-prefix field.
        field: NpmRedirectSettingsField,
        /// Classified refusal reason omitting raw untrusted path content.
        reason: NpmrcPathRefusalReason,
    },
    /// `.npmrc` file byte ceiling fell outside `MIN_NPMRC_FILE_BYTES..=MAX_NPMRC_FILE_BYTES`.
    NpmrcFileBytesOutOfBounds {
        /// Supplied byte ceiling.
        actual_bytes: u64,
        /// Minimum admitted byte ceiling.
        min_bytes: u64,
        /// Maximum admitted byte ceiling.
        max_bytes: u64,
    },
    /// Loopback port bounds had `min_port > max_port`.
    InvertedLoopbackPortRange {
        /// Supplied minimum port.
        min_port: u16,
        /// Supplied maximum port.
        max_port: u16,
    },
    /// `default_backup_policy` was absent from `allowed_backup_policies`.
    DefaultBackupPolicyNotAllowed {
        /// Disallowed default backup policy.
        policy: RedirectBackupPolicy,
    },
    /// A process-boundary call deadline fell outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Offending call-deadline field.
        field: NpmRedirectSettingsField,
        /// Supplied deadline in milliseconds.
        actual_millis: u64,
        /// Minimum admitted deadline in milliseconds.
        min_millis: u64,
        /// Maximum admitted deadline in milliseconds.
        max_millis: u64,
    },
}

impl fmt::Display for NpmRedirectSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RedirectDeclaration(err) => write!(f, "redirect declaration refusal: {err}"),
            Self::DocumentTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "npm redirect settings JSON document length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidUtf8Document => {
                write!(f, "npm redirect settings document is not valid UTF-8")
            }
            Self::InvalidJsonSyntax { message } => {
                write!(f, "npm redirect settings JSON syntax error: {message}")
            }
            Self::JsonDepthExceeded { max_depth } => {
                write!(
                    f,
                    "npm redirect settings JSON nesting exceeds maximum depth {max_depth}"
                )
            }
            Self::RootMustBeJsonObject => {
                write!(f, "npm redirect settings JSON root must be an object")
            }
            Self::UnsupportedSchemaVersion {
                actual_version,
                supported_version,
            } => write!(
                f,
                "unsupported npm redirect settings schema version {actual_version} (supported: {supported_version})"
            ),
            Self::UnknownField { field_name } => {
                write!(f, "unknown npm redirect settings field `{field_name}`")
            }
            Self::InvalidFieldType {
                field,
                expected_kind,
            } => write!(
                f,
                "npm redirect settings field `{}` must be {}",
                field.name(),
                expected_kind.name()
            ),
            Self::EmptyAllowedSet { field } => {
                write!(
                    f,
                    "npm redirect settings field `{}` must not be empty",
                    field.name()
                )
            }
            Self::IncompatibleScopeAndTargetBindings { scope } => write!(
                f,
                "admitted redirect scope `{}` is incompatible with all admitted target bindings",
                scope.name()
            ),
            Self::MissingRequiredRootPrefix { binding_kind } => write!(
                f,
                "admitted target binding `{}` requires an explicit holder-scoped root prefix",
                binding_kind.name()
            ),
            Self::InvalidRootPrefix { field, reason } => write!(
                f,
                "invalid root prefix for `{}`: {}",
                field.name(),
                reason.name()
            ),
            Self::NpmrcFileBytesOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "max_npmrc_file_bytes {actual_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::InvertedLoopbackPortRange { min_port, max_port } => write!(
                f,
                "inverted loopback port bounds: min_port {min_port} > max_port {max_port}"
            ),
            Self::DefaultBackupPolicyNotAllowed { policy } => write!(
                f,
                "default backup policy `{}` is not in allowed_backup_policies",
                policy.name()
            ),
            Self::CallDeadlineOutOfBounds {
                field,
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "call deadline `{}` value {actual_millis}ms is outside {min_millis}..={max_millis}ms",
                field.name()
            ),
        }
    }
}

impl Error for NpmRedirectSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::RedirectDeclaration(err) => Some(err),
            Self::DocumentTooLarge { .. }
            | Self::InvalidUtf8Document
            | Self::InvalidJsonSyntax { .. }
            | Self::JsonDepthExceeded { .. }
            | Self::RootMustBeJsonObject
            | Self::UnsupportedSchemaVersion { .. }
            | Self::UnknownField { .. }
            | Self::InvalidFieldType { .. }
            | Self::EmptyAllowedSet { .. }
            | Self::IncompatibleScopeAndTargetBindings { .. }
            | Self::MissingRequiredRootPrefix { .. }
            | Self::InvalidRootPrefix { .. }
            | Self::NpmrcFileBytesOutOfBounds { .. }
            | Self::InvertedLoopbackPortRange { .. }
            | Self::DefaultBackupPolicyNotAllowed { .. }
            | Self::CallDeadlineOutOfBounds { .. } => None,
        }
    }
}
