//! Public configuration constants, closed-set identifiers, four-slot admission signature types, validated [`OsFilesystemSettings`] value object, and pre-fold [`OsFilesystemSettingsError`] refusal enum for [`super`].

use std::path::PathBuf;

use filesystem_port::declaration::{FilesystemDeclarationError, FilesystemHolderScope};

/// Sole admitted configuration document schema version (`1_u32`); every other version is refused as a configuration refusal so schema evolution remains strictly additive.
pub const OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION: u32 = 1_u32;

/// Shipped operational process-boundary call-deadline default in milliseconds (`30_000_u64`, `30` seconds) applied when `"call_deadline_millis"` is omitted.
pub const DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS: u64 = 30_000_u64;

/// Shipped per-call I/O byte ceiling (`67_108_864_u64`, `64 MiB`) applied when `"max_io_bytes"` is omitted.
pub const DEFAULT_FILESYSTEM_MAX_IO_BYTES: u64 = 67_108_864_u64;

/// Minimum UTF-8 byte length of `"root_directory"` (`1_usize`).
pub const MIN_ROOT_DIRECTORY_BYTE_LENGTH: usize = 1_usize;

/// Maximum UTF-8 byte length of `"root_directory"` (`1_024_usize`).
pub const MAX_ROOT_DIRECTORY_BYTE_LENGTH: usize = 1_024_usize;

/// Pre-allocation UTF-8 byte ceiling on untrusted JSON object keys (`64_usize`).
pub const MAX_SETTINGS_KEY_BYTE_LENGTH: usize = 64_usize;

/// Pre-allocation UTF-8 byte ceiling on untrusted `"holder_scope"` strings (`64_usize`).
pub const MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH: usize = 64_usize;

/// Single-segment child directory beneath `root_directory` (`{holder_root}/tmp/`) on the committed target's volume for atomic temp-then-rename staging and provisional backups (`PR-04`).
pub const SAME_VOLUME_STAGING_DIR_NAME: &str = "tmp";

/// Maximum raw byte input length accepted by `fuzz/fuzz_targets/settings.rs` before `serde_json::from_slice` parsing into `serde_json::Value` (`4_096_usize`).
pub const MAX_SETTINGS_FUZZ_INPUT_BYTES: usize = 4_096_usize;

/// Closed-set identifier typing every recognized JSON configuration key for [`super::admit_os_filesystem_settings`].
///
/// # Examples
///
/// ```
/// // Covers: SI-05, BRANCH-SETTINGS-FIELD-NAME, BRANCH-SETTINGS-FIELD-ADMIT-KNOWN, BRANCH-SETTINGS-FIELD-REFUSE-UNKNOWN, BRANCH-SETTINGS-FIELD-REFUSE-OVERSIZED
/// // Contract: OsFilesystemSettingsField round-trips canonical snake-case key spellings and refuses unknown or oversized keys.
/// // Arrange: known key "holder_scope", unknown key "extra", and a 65-byte oversized key.
/// // Act: call OsFilesystemSettingsField::name, try_from_name, and TryFrom<&str>.
/// // Assert: "holder_scope" admits HolderScope, "extra" returns UnknownField, and 65 bytes returns OversizedFieldName.
/// use adapter_filesystem_os::settings::{
///     MAX_SETTINGS_KEY_BYTE_LENGTH, OsFilesystemSettingsError, OsFilesystemSettingsField,
/// };
///
/// // Arrange
/// let oversized = "k".repeat(MAX_SETTINGS_KEY_BYTE_LENGTH + 1);
///
/// // Act
/// let admitted = OsFilesystemSettingsField::try_from_name(OsFilesystemSettingsField::HolderScope.name());
/// let via_trait = OsFilesystemSettingsField::try_from("root_directory");
/// let unknown = OsFilesystemSettingsField::try_from_name("extra");
/// let too_long = OsFilesystemSettingsField::try_from_name(&oversized);
///
/// // Assert
/// assert_eq!(admitted, Ok(OsFilesystemSettingsField::HolderScope));
/// assert_eq!(via_trait, Ok(OsFilesystemSettingsField::RootDirectory));
/// assert_eq!(
///     unknown,
///     Err(OsFilesystemSettingsError::UnknownField {
///         field_name: String::from("extra"),
///     })
/// );
/// assert_eq!(
///     too_long,
///     Err(OsFilesystemSettingsError::OversizedFieldName {
///         actual_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH + 1,
///         max_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsFilesystemSettingsField {
    /// Configuration schema version key (`"schema_version"`).
    SchemaVersion,
    /// Least-authority holder scope key (`"holder_scope"`).
    HolderScope,
    /// Host-absolute holder root directory key (`"root_directory"`).
    RootDirectory,
    /// Optional operational call deadline key in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Optional per-call I/O byte ceiling key (`"max_io_bytes"`).
    MaxIoBytes,
}

/// Two-arm boundary admission return type for [`OsFilesystemSettingsField::try_from_name`] and [`TryFrom<&str>`].
pub type OsFilesystemSettingsFieldAdmissionReturn =
    Result<OsFilesystemSettingsField, OsFilesystemSettingsError>;

/// Closed-set identifier typing observed and expected JSON value kinds in configuration refusals.
///
/// # Examples
///
/// ```
/// // Covers: SI-05, BRANCH-JSON-VALUE-KIND-CLASSIFY-AND-NAME
/// // Contract: SettingsJsonValueKind::from_json_value classifies every serde_json::Value variant and name returns its canonical lowercase spelling.
/// // Arrange: JSON string and JSON object values.
/// // Act: classify both via SettingsJsonValueKind::from_json_value and inspect name().
/// // Assert: string classifies as SettingsJsonValueKind::String ("string") and object classifies as SettingsJsonValueKind::Object ("object").
/// use adapter_filesystem_os::settings::SettingsJsonValueKind;
///
/// // Arrange
/// let text = serde_json::Value::String(String::from("ok"));
/// let object = serde_json::json!({});
///
/// // Act
/// let text_kind = SettingsJsonValueKind::from_json_value(&text);
/// let object_kind = SettingsJsonValueKind::from_json_value(&object);
///
/// // Assert
/// assert_eq!(text_kind, SettingsJsonValueKind::String);
/// assert_eq!(text_kind.name(), "string");
/// assert_eq!(object_kind, SettingsJsonValueKind::Object);
/// assert_eq!(object_kind.name(), "object");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsJsonValueKind {
    /// JSON `null` (`"null"`).
    Null,
    /// JSON boolean (`"bool"`).
    Bool,
    /// JSON number (`"number"`).
    Number,
    /// JSON string (`"string"`).
    String,
    /// JSON array (`"array"`).
    Array,
    /// JSON object (`"object"`).
    Object,
}

/// Fieldless collaborator dependency slot for [`super::admit_os_filesystem_settings`]; settings admission is pure and performs zero OS I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitOsFilesystemSettingsDeps {}

/// Fieldless trusted-parameter slot for [`super::admit_os_filesystem_settings`]; every configuration input arrives in the untrusted `serde_json::Value` payload slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitOsFilesystemSettingsParams {}

/// Validated holder-scoped operating-system filesystem settings constructed exclusively by [`super::admit_os_filesystem_settings`] (`SI-05`, `PR-04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsFilesystemSettings {
    pub(super) schema_version: u32,
    pub(super) holder_scope: FilesystemHolderScope,
    pub(super) root_directory: PathBuf,
    pub(super) staging_temp_directory: PathBuf,
    pub(super) call_deadline_millis: u64,
    pub(super) max_io_bytes: u64,
}

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal returned by [`super::admit_os_filesystem_settings`] and [`OsFilesystemSettingsField::try_from_name`].
///
/// # Examples
///
/// ```
/// // Covers: SI-05, BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE, BRANCH-SETTINGS-ERROR-SOURCE-DELEGATE, BRANCH-SETTINGS-ERROR-SOURCE-NONE
/// // Contract: OsFilesystemSettingsError formats secret-free diagnostics, delegates Error::source for FilesystemDeclaration, and returns None for local refusals.
/// // Arrange: local MissingRequiredField refusal and FilesystemDeclaration(UnknownIdentifierName) refusal.
/// // Act: format both via Display and inspect std::error::Error::source().
/// // Assert: local refusal has source() == None and mentions "root_directory"; declaration refusal downcasts source() to &FilesystemDeclarationError.
/// use std::error::Error;
/// use adapter_filesystem_os::settings::{OsFilesystemSettingsError, OsFilesystemSettingsField};
/// use filesystem_port::declaration::{FilesystemDeclarationDomain, FilesystemDeclarationError};
///
/// // Arrange
/// let local = OsFilesystemSettingsError::MissingRequiredField {
///     field: OsFilesystemSettingsField::RootDirectory,
/// };
/// let inner = FilesystemDeclarationError::UnknownIdentifierName {
///     domain: FilesystemDeclarationDomain::HolderScope,
///     unrecognized_name: String::from("bad_scope"),
/// };
/// let delegated = OsFilesystemSettingsError::FilesystemDeclaration(inner.clone());
///
/// // Act
/// let local_text = format!("{local}");
/// let local_source_is_none = local.source().is_none();
/// let recovered = delegated
///     .source()
///     .and_then(|source| source.downcast_ref::<FilesystemDeclarationError>());
///
/// // Assert
/// assert!(local_text.contains("root_directory"));
/// assert!(local_source_is_none);
/// assert_eq!(recovered, Some(&inner));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OsFilesystemSettingsError {
    /// Untrusted settings document was not a JSON object.
    DocumentNotObject {
        /// Observed non-object JSON value kind.
        actual_kind: SettingsJsonValueKind,
    },
    /// Untrusted JSON object key exceeded [`MAX_SETTINGS_KEY_BYTE_LENGTH`].
    OversizedFieldName {
        /// Observed UTF-8 byte length of the oversized key.
        actual_bytes: usize,
        /// Maximum permitted key byte length ([`MAX_SETTINGS_KEY_BYTE_LENGTH`]).
        max_bytes: usize,
    },
    /// Untrusted JSON object key matched no variant of [`OsFilesystemSettingsField`].
    UnknownField {
        /// Bounded unrecognized field key (`len <= MAX_SETTINGS_KEY_BYTE_LENGTH`).
        field_name: String,
    },
    /// Required settings key was omitted from the configuration object.
    MissingRequiredField {
        /// Omitted required configuration field.
        field: OsFilesystemSettingsField,
    },
    /// Present settings key carried a JSON value of an unexpected kind.
    UnexpectedValueKind {
        /// Field whose value had the wrong JSON kind.
        field: OsFilesystemSettingsField,
        /// Expected JSON value kind for `field`.
        expected_kind: SettingsJsonValueKind,
        /// Observed JSON value kind for `field`.
        actual_kind: SettingsJsonValueKind,
    },
    /// Numeric field could not be represented as the required unsigned integer type (negative, fractional, or out of integer range).
    InvalidIntegerRepresentation {
        /// Numeric configuration field with an invalid integer representation.
        field: OsFilesystemSettingsField,
    },
    /// Admitted integer `"schema_version"` differed from [`OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Observed schema version integer.
        actual_version: u32,
        /// Supported schema version ([`OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION`]).
        supported_version: u32,
    },
    /// `"holder_scope"` string exceeded [`MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH`].
    OversizedHolderScopeName {
        /// Observed UTF-8 byte length of `"holder_scope"`.
        actual_bytes: usize,
        /// Maximum permitted `"holder_scope"` byte length ([`MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH`]).
        max_bytes: usize,
    },
    /// `"holder_scope"` failed [`FilesystemHolderScope::try_from_name`], carrying [`FilesystemDeclarationError`] unchanged.
    FilesystemDeclaration(FilesystemDeclarationError),
    /// `"root_directory"` was empty (`0` bytes).
    EmptyRootDirectory,
    /// `"root_directory"` exceeded [`MAX_ROOT_DIRECTORY_BYTE_LENGTH`].
    RootDirectoryTooLong {
        /// Observed UTF-8 byte length of `"root_directory"`.
        actual_bytes: usize,
        /// Maximum permitted `"root_directory"` byte length ([`MAX_ROOT_DIRECTORY_BYTE_LENGTH`]).
        max_bytes: usize,
    },
    /// `"root_directory"` contained `'\0'` or another control character (`char::is_control`).
    RootDirectoryControlCharacter,
    /// `"root_directory"` was not host-absolute or lacked `std::path::Component::RootDir`.
    RootDirectoryNotAbsolute,
    /// `"root_directory"` contained a `"."` or `".."` raw segment or `Component::CurDir` / `Component::ParentDir`.
    RootDirectoryNonCanonicalSegment,
    /// `"root_directory"` named a bare OS root with zero `Component::Normal` directory segments.
    RootDirectoryMissingDirectorySegment,
    /// A `Component::Normal` segment of `"root_directory"` exceeded [`filesystem_port::declaration::MAX_PATH_SEGMENT_BYTE_LENGTH`].
    RootDirectorySegmentTooLong {
        /// Observed encoded byte length of the offending segment.
        actual_bytes: usize,
        /// Maximum permitted segment byte length (`MAX_PATH_SEGMENT_BYTE_LENGTH`).
        max_bytes: usize,
    },
    /// `"call_deadline_millis"` lay outside `MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Observed deadline in milliseconds.
        actual_millis: u64,
        /// Minimum permitted deadline in milliseconds.
        min_millis: u64,
        /// Maximum permitted deadline in milliseconds.
        max_millis: u64,
    },
    /// `"max_io_bytes"` lay outside `MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`.
    MaxIoBytesOutOfBounds {
        /// Observed per-call I/O byte ceiling.
        actual_bytes: u64,
        /// Minimum permitted per-call I/O byte ceiling.
        min_bytes: u64,
        /// Maximum permitted per-call I/O byte ceiling.
        max_bytes: u64,
    },
}

/// Two-arm outcome returned by [`super::admit_os_filesystem_settings`].
pub type AdmitOsFilesystemSettingsReturn = Result<OsFilesystemSettings, OsFilesystemSettingsError>;

/// Named four-slot validating function signature for [`super::admit_os_filesystem_settings`].
pub type AdmitOsFilesystemSettingsFn = fn(
    &AdmitOsFilesystemSettingsDeps,
    AdmitOsFilesystemSettingsParams,
    serde_json::Value,
) -> AdmitOsFilesystemSettingsReturn;
