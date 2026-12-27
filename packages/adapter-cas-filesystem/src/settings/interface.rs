//! Public constants, closed-set diagnostic enums, bounded value objects, aggregate settings, admission parameter structs, return type aliases, and pre-fold configuration refusal error for [`super`].

use cas_port::declaration::{
    CasDeclarationError, CasEvictionFormDescriptor, CasQuotaFormDescriptor, CasTarballByteLimit,
    CasTarballLimitPreset,
};

/// Additive configuration document schema version reserving `0_u32` so uninitialized or absent version fields never alias a valid document (`XA-01`).
pub const FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1: u32 = 1;

/// Pre-parse raw UTF-8 JSON byte ceiling (`16 KiB`) refusing oversized untrusted configuration documents ahead of parser allocation (`XA-01`).
pub const MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES: usize = 16_384;

/// Structural nesting-depth ceiling refusing deeply nested untrusted JSON documents ahead of unbounded recursion (`XA-01`).
pub const MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH: usize = 4;

/// Minimum holder-scoped plaintext CAS root directory path byte length (`1`, `PR-04`, `PR-05`).
pub const MIN_CAS_ROOT_PATH_BYTES: usize = 1;

/// Maximum holder-scoped plaintext CAS root directory path byte length (`4_096`, `PATH_MAX`, `PR-04`, `PR-05`).
pub const MAX_CAS_ROOT_PATH_BYTES: usize = 4_096;

/// Minimum single-segment staging subdirectory label byte length (`1`, `PR-04`).
pub const MIN_CAS_STAGING_SUBDIR_BYTES: usize = 1;

/// Maximum single-segment staging subdirectory label byte length (`64`, `PR-04`).
pub const MAX_CAS_STAGING_SUBDIR_BYTES: usize = 64;

/// Default single-segment subdirectory label within the CAS root for atomic temp-then-rename staging (`PR-04`).
pub const DEFAULT_CAS_STAGING_SUBDIR_NAME: &str = "tmp-staging";

/// Default per-tarball byte ceiling preset (`64 MiB`, `PR-04`).
pub const DEFAULT_CAS_TARBALL_LIMIT_PRESET: CasTarballLimitPreset =
    CasTarballLimitPreset::StandardPackage64MiB;

/// Default plaintext CAS quota form (`UnboundedRetention`, `PR-05`).
pub const DEFAULT_CAS_QUOTA_FORM: CasQuotaFormDescriptor =
    CasQuotaFormDescriptor::UnboundedRetention;

/// Default unpinned eviction policy (`EvictUnpinnedLeastRecentlyUsedWithWarning`, `PR-05`).
pub const DEFAULT_CAS_EVICTION_FORM: CasEvictionFormDescriptor =
    CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning;

/// Minimum operational call deadline in milliseconds (`100` ms, `XA-01`, `PR-04`, `PR-06`).
pub const MIN_CAS_CALL_DEADLINE_MILLIS: u64 = 100;

/// Default operational call deadline in milliseconds (`15_000` ms, `XA-01`, `PR-04`, `PR-06`).
pub const DEFAULT_CAS_CALL_DEADLINE_MILLIS: u64 = 15_000;

/// Maximum operational call deadline in milliseconds (`300_000` ms, `XA-01`, `PR-04`, `PR-06`).
pub const MAX_CAS_CALL_DEADLINE_MILLIS: u64 = 300_000;

/// Minimum concurrent temp-staging commit ceiling (`1`, `PR-04`).
pub const MIN_CAS_MAX_CONCURRENT_COMMITS: u16 = 1;

/// Default concurrent temp-staging commit ceiling (`8`, `PR-04`).
pub const DEFAULT_CAS_MAX_CONCURRENT_COMMITS: u16 = 8;

/// Maximum concurrent temp-staging commit ceiling (`64`, `PR-04`).
pub const MAX_CAS_MAX_CONCURRENT_COMMITS: u16 = 64;

/// Minimum per-artifact live-project pin cardinality ceiling (`1`, `PR-05`).
pub const MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT: u32 = 1;

/// Default per-artifact live-project pin cardinality ceiling (`1_024`, `PR-05`).
pub const DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT: u32 = 1_024;

/// Maximum per-artifact live-project pin cardinality ceiling (`65_536`, `PR-05`).
pub const MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT: u32 = 65_536;

/// Closed-set JSON field identifier for filesystem CAS configuration documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemCasSettingsField {
    /// Required schema version (`"schema_version"`).
    SchemaVersion,
    /// Required absolute holder-scoped plaintext CAS root path (`"cas_root_path"`).
    CasRootPath,
    /// Optional single-segment staging subdirectory label (`"staging_subdir_name"`).
    StagingSubdirName,
    /// Optional quota mode (`"quota_mode"`).
    QuotaMode,
    /// Conditional bounded quota byte ceiling (`"max_retained_bytes"`).
    MaxRetainedBytes,
    /// Optional unpinned eviction policy (`"eviction_policy"`).
    EvictionPolicy,
    /// Optional per-tarball byte ceiling (`"max_tarball_bytes"`).
    MaxTarballBytes,
    /// Optional operational call deadline in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Optional concurrent staging commit ceiling (`"max_concurrent_commits"`).
    MaxConcurrentCommits,
    /// Optional per-artifact live-project pin cardinality ceiling (`"max_pinned_projects_per_root"`).
    MaxPinnedProjectsPerRoot,
    /// Optional symlink policy override (`"symlink_policy"`).
    SymlinkPolicy,
    /// Optional ciphertext isolation override (`"ciphertext_isolation"`).
    CiphertextIsolation,
    /// Optional local hit access boundary override (`"hit_access_boundary"`).
    HitAccessBoundary,
}

/// Closed-set expected JSON value kind for type-narrowing diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemCasJsonExpectedType {
    /// JSON object (`"object"`).
    Object,
    /// JSON string (`"string"`).
    String,
    /// Unsigned JSON integer (`"unsigned_integer"`).
    UnsignedInteger,
}

/// Closed-set path validation rejection reason for CAS root and staging subdirectory intake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemCasPathRejectionReason {
    /// Path or segment is empty (`"empty"`).
    Empty,
    /// Path or segment exceeds its declared byte ceiling (`"exceeds_max_length"`).
    ExceedsMaxLength,
    /// Path or segment contains an embedded NUL byte (`"contains_nul_byte"`).
    ContainsNulByte,
    /// Root path lacks an absolute platform root prefix (`"not_absolute"`).
    NotAbsolute,
    /// Root path contains a parent-traversal (`..`) segment (`"contains_parent_traversal"`).
    ContainsParentTraversal,
    /// Staging subdirectory contains `'/'` or `'\\'` (`"contains_path_separator"`).
    ContainsPathSeparator,
    /// Staging subdirectory equals `"."` or `".."` (`"reserved_dot_segment"`).
    ReservedDotSegment,
}

/// Constructor parameters for [`FilesystemCasRootPath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasRootPathParams {
    /// Candidate absolute holder-scoped plaintext CAS root directory path.
    pub raw: String,
}

/// Validated absolute holder-scoped plaintext CAS root directory path (`PR-04`, `PR-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasRootPath {
    pub(super) raw: String,
}

/// Return type for [`FilesystemCasRootPath::try_new`].
pub type FilesystemCasRootPathReturn = Result<FilesystemCasRootPath, FilesystemCasSettingsError>;

/// Constructor parameters for [`FilesystemCasStagingSubdir::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasStagingSubdirParams {
    /// Candidate single-segment staging subdirectory label.
    pub name: String,
}

/// Validated single-segment staging subdirectory label within the CAS root (`PR-04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasStagingSubdir {
    pub(super) name: String,
}

/// Return type for [`FilesystemCasStagingSubdir::try_new`].
pub type FilesystemCasStagingSubdirReturn =
    Result<FilesystemCasStagingSubdir, FilesystemCasSettingsError>;

/// Constructor parameters for [`FilesystemCasCallDeadline::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasCallDeadlineParams {
    /// Candidate operational call deadline in milliseconds.
    pub millis: u64,
}

/// Validated operational call deadline bounded to `[MIN_CAS_CALL_DEADLINE_MILLIS, MAX_CAS_CALL_DEADLINE_MILLIS]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasCallDeadline {
    pub(super) millis: u64,
}

/// Return type for [`FilesystemCasCallDeadline::try_new`].
pub type FilesystemCasCallDeadlineReturn =
    Result<FilesystemCasCallDeadline, FilesystemCasSettingsError>;

/// Constructor parameters for [`FilesystemCasConcurrencyLimit::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasConcurrencyLimitParams {
    /// Candidate concurrent temp-staging commit ceiling.
    pub max_concurrent_commits: u16,
}

/// Validated concurrent temp-staging commit ceiling bounded to `[MIN_CAS_MAX_CONCURRENT_COMMITS, MAX_CAS_MAX_CONCURRENT_COMMITS]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasConcurrencyLimit {
    pub(super) max_concurrent_commits: u16,
}

/// Return type for [`FilesystemCasConcurrencyLimit::try_new`].
pub type FilesystemCasConcurrencyLimitReturn =
    Result<FilesystemCasConcurrencyLimit, FilesystemCasSettingsError>;

/// Constructor parameters for [`FilesystemCasPinCardinalityLimit::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasPinCardinalityLimitParams {
    /// Candidate per-artifact live-project pin cardinality ceiling.
    pub max_pinned_projects_per_root: u32,
}

/// Validated per-artifact live-project pin cardinality ceiling bounded to `[MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT, MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasPinCardinalityLimit {
    pub(super) max_pinned_projects_per_root: u32,
}

/// Return type for [`FilesystemCasPinCardinalityLimit::try_new`].
pub type FilesystemCasPinCardinalityLimitReturn =
    Result<FilesystemCasPinCardinalityLimit, FilesystemCasSettingsError>;

/// Constructor parameters for [`FilesystemCasSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasSettingsParams {
    /// Validated absolute holder-scoped plaintext CAS root directory path.
    pub cas_root_path: FilesystemCasRootPath,
    /// Validated single-segment temp-staging subdirectory label.
    pub staging_subdir: FilesystemCasStagingSubdir,
    /// Plaintext CAS quota mode and optional positive byte ceiling.
    pub quota_form: CasQuotaFormDescriptor,
    /// Unpinned plaintext eviction policy.
    pub eviction_form: CasEvictionFormDescriptor,
    /// Per-tarball byte ceiling.
    pub max_tarball_byte_limit: CasTarballByteLimit,
    /// Bounded operational call deadline.
    pub call_deadline: FilesystemCasCallDeadline,
    /// Bounded concurrent temp-staging commit ceiling.
    pub concurrency_limit: FilesystemCasConcurrencyLimit,
    /// Bounded per-artifact live-project pin cardinality ceiling.
    pub pin_cardinality_limit: FilesystemCasPinCardinalityLimit,
}

/// Constructor parameters for [`FilesystemCasSettings::with_defaults_for_root`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasDefaultsForRootParams {
    /// Validated absolute holder-scoped plaintext CAS root directory path.
    pub cas_root_path: FilesystemCasRootPath,
}

/// Validated aggregate settings for `adapter-cas-filesystem` (`XA-01`, `PR-04`, `PR-05`, `PR-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasSettings {
    pub(super) cas_root_path: FilesystemCasRootPath,
    pub(super) staging_subdir: FilesystemCasStagingSubdir,
    pub(super) quota_form: CasQuotaFormDescriptor,
    pub(super) eviction_form: CasEvictionFormDescriptor,
    pub(super) max_tarball_byte_limit: CasTarballByteLimit,
    pub(super) call_deadline: FilesystemCasCallDeadline,
    pub(super) concurrency_limit: FilesystemCasConcurrencyLimit,
    pub(super) pin_cardinality_limit: FilesystemCasPinCardinalityLimit,
}

/// Return type for [`FilesystemCasSettings::try_new`], [`super::admit_filesystem_cas_settings_json_bytes`], and [`super::admit_filesystem_cas_settings_value`].
pub type FilesystemCasSettingsReturn = Result<FilesystemCasSettings, FilesystemCasSettingsError>;

/// Parameters for [`super::admit_filesystem_cas_settings_json_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemCasJsonBytesAdmissionParams<'a> {
    /// Raw untrusted UTF-8 JSON configuration bytes.
    pub raw_json: &'a [u8],
}

/// Parameters for [`super::admit_filesystem_cas_settings_value`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilesystemCasJsonValueAdmissionParams<'a> {
    /// Untrusted parsed JSON configuration document.
    pub document: &'a serde_json::Value,
}

/// Distinct secret-free pre-fold configuration refusal for `adapter-cas-filesystem` (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilesystemCasSettingsError {
    /// Raw JSON byte length exceeded [`MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES`].
    RawJsonExceedsCeiling {
        /// Observed raw byte length.
        actual_bytes: usize,
        /// Declared maximum byte ceiling.
        max_bytes: usize,
    },
    /// Raw input was invalid UTF-8 or malformed JSON syntax.
    MalformedJsonSyntax,
    /// Structural JSON nesting depth exceeded [`MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH`].
    JsonDepthExceedsCeiling {
        /// Declared maximum structural nesting depth.
        max_depth: usize,
    },
    /// Root document or named field carried an unexpected JSON value kind.
    UnexpectedJsonType {
        /// Rejecting field, or `None` for the top-level root document.
        field: Option<FilesystemCasSettingsField>,
        /// Expected JSON value kind.
        expected: FilesystemCasJsonExpectedType,
    },
    /// Top-level JSON object carried an unrecognized configuration key.
    UnknownSettingsKey,
    /// Required configuration field was absent.
    MissingRequiredField {
        /// Missing required field identifier.
        field: FilesystemCasSettingsField,
    },
    /// Declared `schema_version` differed from [`FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1`].
    UnsupportedSchemaVersion {
        /// Declared schema version integer.
        declared_version: u64,
        /// Supported schema version constant.
        supported_version: u32,
    },
    /// CAS root path or staging subdirectory violated path confinement bounds.
    InvalidPath {
        /// Rejecting path field identifier.
        field: FilesystemCasSettingsField,
        /// Closed path rejection reason.
        reason: FilesystemCasPathRejectionReason,
    },
    /// Delegated [`cas_port::declaration`] spelling or bound admission failed.
    Declaration(CasDeclarationError),
    /// `max_retained_bytes` was supplied under `unbounded_retention` quota mode.
    UnexpectedMaxRetainedBytesForUnboundedQuota,
    /// `max_retained_bytes` was omitted under `bounded_bytes` quota mode.
    MissingMaxRetainedBytesForBoundedQuota,
    /// Bounded plaintext quota ceiling was smaller than the declared per-tarball byte ceiling.
    BoundedQuotaBelowTarballCeiling {
        /// Declared bounded quota ceiling in bytes.
        quota_bytes: u64,
        /// Declared per-tarball byte ceiling in bytes.
        max_tarball_bytes: u64,
    },
    /// Operational call deadline lay outside `[MIN_CAS_CALL_DEADLINE_MILLIS, MAX_CAS_CALL_DEADLINE_MILLIS]`.
    CallDeadlineOutOfBounds {
        /// Declared deadline in milliseconds.
        declared_millis: u64,
        /// Minimum admitted deadline in milliseconds.
        min_millis: u64,
        /// Maximum admitted deadline in milliseconds.
        max_millis: u64,
    },
    /// Concurrent staging commit ceiling lay outside `[MIN_CAS_MAX_CONCURRENT_COMMITS, MAX_CAS_MAX_CONCURRENT_COMMITS]`.
    ConcurrencyLimitOutOfBounds {
        /// Declared concurrent commit ceiling.
        declared_limit: u64,
        /// Minimum admitted ceiling.
        min_limit: u16,
        /// Maximum admitted ceiling.
        max_limit: u16,
    },
    /// Per-artifact live-project pin cardinality ceiling lay outside `[MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT, MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT]`.
    PinCardinalityLimitOutOfBounds {
        /// Declared pin cardinality ceiling.
        declared_limit: u64,
        /// Minimum admitted ceiling.
        min_limit: u32,
        /// Maximum admitted ceiling.
        max_limit: u32,
    },
    /// Policy override attempted to weaken zero-symlink (`PR-04`), ciphertext-isolation (`PR-05`), or local-only hit-serving (`PR-06`) invariants.
    NonCompliantPolicyOverride {
        /// Policy field whose override was refused.
        field: FilesystemCasSettingsField,
    },
}
