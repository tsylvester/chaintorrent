//! Public pre-parse bounds, primitive constructor error, closed intake identifiers, and validated intake primitives for [`super`].

use std::num::NonZeroUsize;

use crate::error::ConfigurationRefusal;

/// Minimum admitted pre-parse JSON plan-document byte ceiling (`64`, refusing degenerate ceilings smaller than a minimal valid `v1` envelope).
pub const MIN_PLAN_DOCUMENT_BYTE_CEILING: usize = 64;

/// Standard pre-parse JSON plan-document byte ceiling (`262_144`, `256 KiB`, enclosing full multi-stage daemon and installer plans across all `46` families).
pub const DEFAULT_MAX_PLAN_DOCUMENT_BYTES: usize = 262_144;

/// Hard upper pre-parse JSON plan-document byte ceiling (`1_048_576`, `1 MiB`, ensuring caller configuration never disables bounded pre-parse intake).
pub const MAX_PLAN_DOCUMENT_BYTE_CEILING: usize = 1_048_576;

/// Maximum byte length of a validated canonical lowercase [`PlanName`] (`128`, in parity with [`crate::error::MAX_STAGE_ID_BYTE_LENGTH`]).
pub const MAX_PLAN_NAME_BYTE_LENGTH: usize = 128;

/// Maximum number of stages admitted per plan document (`128`).
pub const MAX_PLAN_STAGES: usize = 128;

/// Maximum number of directed product-flow edges admitted per plan document (`512`).
pub const MAX_PLAN_EDGES: usize = 512;

/// Maximum number of narrowed parameter entries admitted per stage (`64`).
pub const MAX_STAGE_PARAMETER_ENTRIES: usize = 64;

/// Maximum byte length of a validated canonical snake-case [`StageParameterKey`] (`128`).
pub const MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH: usize = 128;

/// Maximum byte length of a validated [`BoundedPlanText`] scalar value (`256`).
pub const MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH: usize = 256;

/// Maximum number of scalar items admitted in a narrowed parameter or settings list (`64`).
pub const MAX_STAGE_PARAMETER_LIST_ITEMS: usize = 64;

/// Maximum number of per-stage narrowed operational settings sections admitted per plan document (`128`).
pub const MAX_MEMBER_SETTINGS_SECTIONS: usize = 128;

/// Maximum number of keys admitted per narrowed member-settings object at any nesting level (`64`).
pub const MAX_MEMBER_SETTINGS_ENTRY_COUNT: usize = 64;

/// Maximum object nesting depth admitted when narrowing per-stage operational `member_settings` (`4`).
pub const MAX_MEMBER_SETTINGS_NESTING_DEPTH: usize = 4;

/// Secret-free typed constructor error for caller-supplied intake primitives outside plan-document [`ConfigurationRefusal`]s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanIntakePrimitiveError {
    /// Configured byte ceiling fell below [`MIN_PLAN_DOCUMENT_BYTE_CEILING`].
    ByteCeilingBelowMinimum {
        /// Rejected caller-supplied byte ceiling.
        actual_byte_ceiling: usize,
        /// Minimum admitted byte ceiling ([`MIN_PLAN_DOCUMENT_BYTE_CEILING`]).
        min_byte_ceiling: usize,
    },
    /// Configured byte ceiling exceeded [`MAX_PLAN_DOCUMENT_BYTE_CEILING`].
    ByteCeilingExceedsMaximum {
        /// Rejected caller-supplied byte ceiling.
        actual_byte_ceiling: usize,
        /// Maximum admitted byte ceiling ([`MAX_PLAN_DOCUMENT_BYTE_CEILING`]).
        max_byte_ceiling: usize,
    },
    /// Plan identifier string was empty.
    EmptyPlanName,
    /// Plan identifier exceeded [`MAX_PLAN_NAME_BYTE_LENGTH`].
    PlanNameExceedsMaximum {
        /// Rejected byte length.
        actual_byte_length: usize,
        /// Maximum admitted byte length ([`MAX_PLAN_NAME_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Plan identifier carried a disallowed byte at `byte_index`.
    InvalidPlanNameByte {
        /// Zero-based index of the lowest offending byte.
        byte_index: usize,
        /// Offending raw byte value.
        byte: u8,
    },
    /// Stage parameter key string was empty.
    EmptyParameterKey,
    /// Stage parameter key exceeded [`MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH`].
    ParameterKeyExceedsMaximum {
        /// Rejected byte length.
        actual_byte_length: usize,
        /// Maximum admitted byte length ([`MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Stage parameter key carried a disallowed byte at `byte_index`.
    InvalidParameterKeyByte {
        /// Zero-based index of the lowest offending byte.
        byte_index: usize,
        /// Offending raw byte value.
        byte: u8,
    },
    /// Plan text scalar exceeded [`MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH`].
    PlanTextExceedsMaximum {
        /// Rejected byte length.
        actual_byte_length: usize,
        /// Maximum admitted byte length ([`MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Plan text scalar carried an ASCII control byte (`< 0x20` or `0x7F`) at `byte_index`.
    InvalidPlanTextControlByte {
        /// Zero-based index of the lowest offending ASCII control byte.
        byte_index: usize,
        /// Offending raw control byte value.
        byte: u8,
    },
}

/// Closed additive plan-document schema version identifier (`XA-01`, `IC-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, IC-05@v2, BRANCH-DOC-VERSION-SPELLING, BRANCH-DOC-VERSION-ADMITTED, BRANCH-DOC-VERSION-UNSUPPORTED
/// // Contract: PlanDocumentVersion maps V1 to "v1", admits "v1" via try_from_name, and refuses unknown versions via ConfigurationRefusal carrying declared_version_byte_length.
/// // Arrange: PlanDocumentVersion::V1 and an unrecognized schema version spelling "v99".
/// // Act: inspect name(), call try_from_name("v1"), and call try_from_name("v99").
/// // Assert: name equals "v1", try_from_name("v1") returns Ok(V1), and try_from_name("v99") equals Err(ConfigurationRefusal) for UnsupportedSchemaVersion with declared_version_byte_length == 3.
/// use plan_orchestrator::error::{
///     ConfigurationRefusal, ValidatedIntakeConfigurationRefusalDetail,
///     ValidatedIntakeConfigurationRefusalParams,
/// };
/// use plan_orchestrator::plan_intake::PlanDocumentVersion;
///
/// // Arrange
/// let version = PlanDocumentVersion::V1;
/// let expected_refusal = ConfigurationRefusal::from_intake(
///     ValidatedIntakeConfigurationRefusalParams {
///         detail: ValidatedIntakeConfigurationRefusalDetail::UnsupportedSchemaVersion {
///             declared_version_byte_length: 3,
///         },
///     },
/// );
///
/// // Act
/// let spelling = version.name();
/// let admitted = PlanDocumentVersion::try_from_name(spelling);
/// let refused = PlanDocumentVersion::try_from_name("v99");
///
/// // Assert
/// assert_eq!(spelling, "v1");
/// assert_eq!(admitted, Ok(PlanDocumentVersion::V1));
/// assert_eq!(refused, Err(expected_refusal));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlanDocumentVersion {
    /// Initial `v1` JSON plan-document schema (`"v1"`).
    V1,
}

/// Two-arm boundary admission return type for [`PlanDocumentVersion::try_from_name`].
pub type PlanDocumentVersionAdmissionReturn = Result<PlanDocumentVersion, ConfigurationRefusal>;

/// Closed pre-parse plan-document byte-ceiling preset (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlanDocumentByteCeilingPreset {
    /// Minimum valid `v1` envelope ceiling (`"minimum"`, `64` bytes).
    Minimum,
    /// Standard daemon and installer plan ceiling (`"standard"`, `262_144` bytes).
    Standard,
    /// Hard upper pre-parse ceiling (`"maximum"`, `1_048_576` bytes).
    Maximum,
}

/// Constructor parameters for [`PlanDocumentByteCeiling::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanDocumentByteCeilingParams {
    /// Caller-requested pre-parse byte ceiling bounded to [`MIN_PLAN_DOCUMENT_BYTE_CEILING`]..=[`MAX_PLAN_DOCUMENT_BYTE_CEILING`].
    pub max_bytes: usize,
}

/// Constructor parameters for infallible [`PlanDocumentByteCeiling::from_preset`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanDocumentByteCeilingPresetParams {
    /// Closed preset selecting a compile-time positive byte ceiling.
    pub preset: PlanDocumentByteCeilingPreset,
}

/// Validated positive pre-parse JSON plan-document byte ceiling bounded to `64..=1_048_576` bytes.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, BRANCH-BYTE-CEILING-VALID, BRANCH-BYTE-CEILING-PRESET-AND-ACCESSORS, BRANCH-BYTE-CEILING-PRESET-PROJECTIONS
/// // Contract: PlanDocumentByteCeiling admits in-range byte ceilings, maps presets infallibly, and exposes exact NonZeroUsize and usize accessors.
/// // Arrange: Standard preset params and explicit 1024-byte ceiling params.
/// // Act: construct via from_preset and try_new and inspect as_usize() and as_non_zero().
/// // Assert: preset yields 262_144 and try_new yields 1024.
/// use plan_orchestrator::plan_intake::{
///     DEFAULT_MAX_PLAN_DOCUMENT_BYTES, PlanDocumentByteCeiling, PlanDocumentByteCeilingParams,
///     PlanDocumentByteCeilingPreset, PlanDocumentByteCeilingPresetParams, PlanIntakePrimitiveError,
/// };
///
/// // Arrange
/// let preset_params = PlanDocumentByteCeilingPresetParams {
///     preset: PlanDocumentByteCeilingPreset::Standard,
/// };
/// let custom_params = PlanDocumentByteCeilingParams { max_bytes: 1024 };
///
/// // Act
/// let from_preset = PlanDocumentByteCeiling::from_preset(preset_params);
/// let custom = PlanDocumentByteCeiling::try_new(custom_params)?;
///
/// // Assert
/// assert_eq!(from_preset.as_usize(), DEFAULT_MAX_PLAN_DOCUMENT_BYTES);
/// assert_eq!(from_preset.as_non_zero().get(), DEFAULT_MAX_PLAN_DOCUMENT_BYTES);
/// assert_eq!(custom.as_usize(), 1024);
/// # Ok::<(), PlanIntakePrimitiveError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanDocumentByteCeiling {
    pub(super) max_bytes: NonZeroUsize,
}

/// Two-arm constructor return type for [`PlanDocumentByteCeiling::try_new`].
pub type PlanDocumentByteCeilingReturn = Result<PlanDocumentByteCeiling, PlanIntakePrimitiveError>;

/// Constructor parameters for [`PlanName::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanNameConstructorParams {
    /// Candidate canonical lowercase plan identifier (`1..=MAX_PLAN_NAME_BYTE_LENGTH`).
    pub raw: String,
}

/// Validated non-empty bounded canonical lowercase plan identifier.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, IC-05@v2, BRANCH-PLAN-NAME-VALID-AND-ACCESSORS
/// // Contract: PlanName::try_new admits valid bounded lowercase plan identifiers and exposes identical as_str and Display output.
/// // Arrange: PlanNameConstructorParams with "self_host-plan-01".
/// // Act: construct PlanName via try_new and read as_str() and to_string().
/// // Assert: both as_str() and Display output equal "self_host-plan-01".
/// use plan_orchestrator::plan_intake::{
///     PlanIntakePrimitiveError, PlanName, PlanNameConstructorParams,
/// };
///
/// // Arrange
/// let params = PlanNameConstructorParams {
///     raw: "self_host-plan-01".to_owned(),
/// };
///
/// // Act
/// let plan_name = PlanName::try_new(params)?;
///
/// // Assert
/// assert_eq!(plan_name.as_str(), "self_host-plan-01");
/// assert_eq!(plan_name.to_string(), "self_host-plan-01");
/// # Ok::<(), PlanIntakePrimitiveError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlanName {
    pub(super) raw: String,
}

/// Two-arm constructor return type for [`PlanName::try_new`].
pub type PlanNameReturn = Result<PlanName, PlanIntakePrimitiveError>;

/// Constructor parameters for [`StageParameterKey::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageParameterKeyConstructorParams {
    /// Candidate canonical snake-case parameter key (`1..=MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH`).
    pub raw: String,
}

/// Validated non-empty bounded canonical snake-case stage parameter or settings key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageParameterKey {
    pub(super) raw: String,
}

/// Two-arm constructor return type for [`StageParameterKey::try_new`].
pub type StageParameterKeyReturn = Result<StageParameterKey, PlanIntakePrimitiveError>;

/// Constructor parameters for [`BoundedPlanText::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedPlanTextConstructorParams {
    /// Candidate bounded UTF-8 text scalar (`0..=MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH`, zero ASCII control bytes).
    pub raw: String,
}

/// Validated bounded control-byte-free UTF-8 scalar text narrowed from plan parameters or member settings.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedPlanText {
    pub(super) raw: String,
}

/// Two-arm constructor return type for [`BoundedPlanText::try_new`].
pub type BoundedPlanTextReturn = Result<BoundedPlanText, PlanIntakePrimitiveError>;
