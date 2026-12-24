//! Implementations of `ALL`, `name`, `wire_code`, `max_bytes`, and boundary text/wire-code admissions for closed-set document-codec identifiers in [`super`].

use crate::declaration::{MAX_SETTINGS_DOCUMENT_BYTES, MIN_SETTINGS_DOCUMENT_BYTES};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsDocumentParseFailureKind,
    SettingsLocalRefusalCause,
};

use super::interface::{
    SETTINGS_DOCUMENT_V1_ENTRY_FIELD_COUNT, SETTINGS_DOCUMENT_V1_TOP_LEVEL_FIELD_COUNT,
    STANDARD_SETTINGS_DOCUMENT_BYTES, SettingsDocumentCeilingPreset,
    SettingsDocumentCeilingPresetAdmissionReturn, SettingsDocumentEntryField,
    SettingsDocumentEntryFieldAdmissionReturn, SettingsDocumentKind,
    SettingsDocumentKindAdmissionReturn, SettingsDocumentV1Field,
    SettingsDocumentV1FieldAdmissionReturn,
};

fn invalid_identifier_spelling_error() -> SettingsCatalogueError {
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::DocumentParseFailure {
            kind: SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
            setting: None,
        },
        context: None,
        unconsumed_single_use_input: None,
    })
}

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    name: &str,
) -> Result<T, SettingsCatalogueError> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(invalid_identifier_spelling_error())
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    wire_code: u8,
) -> Result<T, SettingsCatalogueError> {
    for &candidate in all {
        if wire_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(invalid_identifier_spelling_error())
}

impl SettingsDocumentKind {
    /// All `2` closed [`SettingsDocumentKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Backup, Self::Export];

    /// Returns the canonical lowercase snake-case spelling for this document kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Backup => "backup",
            Self::Export => "export",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=2_u8`) for this document kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Backup => 1_u8,
            Self::Export => 2_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsDocumentKind`].
    pub fn try_from_name(name: &str) -> SettingsDocumentKindAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, name)
    }

    /// Admits a nonzero boundary wire code into [`SettingsDocumentKind`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsDocumentKindAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, wire_code)
    }
}

impl TryFrom<&str> for SettingsDocumentKind {
    type Error = SettingsCatalogueError;

    fn try_from(value: &str) -> SettingsDocumentKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsDocumentKind {
    type Error = SettingsCatalogueError;

    fn try_from(value: u8) -> SettingsDocumentKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsDocumentV1Field {
    /// All `4` closed [`SettingsDocumentV1Field`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; SETTINGS_DOCUMENT_V1_TOP_LEVEL_FIELD_COUNT] = [
        Self::SchemaVersion,
        Self::DocumentKind,
        Self::ExportedAtUnixMillis,
        Self::Entries,
    ];

    /// Returns the canonical lowercase snake-case spelling for this V1 top-level field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::DocumentKind => "document_kind",
            Self::ExportedAtUnixMillis => "exported_at_unix_millis",
            Self::Entries => "entries",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=4_u8`) for this V1 top-level field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::DocumentKind => 2_u8,
            Self::ExportedAtUnixMillis => 3_u8,
            Self::Entries => 4_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsDocumentV1Field`].
    pub fn try_from_name(name: &str) -> SettingsDocumentV1FieldAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, name)
    }

    /// Admits a nonzero boundary wire code into [`SettingsDocumentV1Field`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsDocumentV1FieldAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, wire_code)
    }
}

impl TryFrom<&str> for SettingsDocumentV1Field {
    type Error = SettingsCatalogueError;

    fn try_from(value: &str) -> SettingsDocumentV1FieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsDocumentV1Field {
    type Error = SettingsCatalogueError;

    fn try_from(value: u8) -> SettingsDocumentV1FieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsDocumentEntryField {
    /// All `2` closed [`SettingsDocumentEntryField`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; SETTINGS_DOCUMENT_V1_ENTRY_FIELD_COUNT] = [Self::Key, Self::Value];

    /// Returns the canonical lowercase snake-case spelling for this entry field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Value => "value",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=2_u8`) for this entry field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Key => 1_u8,
            Self::Value => 2_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsDocumentEntryField`].
    pub fn try_from_name(name: &str) -> SettingsDocumentEntryFieldAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, name)
    }

    /// Admits a nonzero boundary wire code into [`SettingsDocumentEntryField`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsDocumentEntryFieldAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, wire_code)
    }
}

impl TryFrom<&str> for SettingsDocumentEntryField {
    type Error = SettingsCatalogueError;

    fn try_from(value: &str) -> SettingsDocumentEntryFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsDocumentEntryField {
    type Error = SettingsCatalogueError;

    fn try_from(value: u8) -> SettingsDocumentEntryFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsDocumentCeilingPreset {
    /// All `3` closed [`SettingsDocumentCeilingPreset`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Minimum256B, Self::Standard64KiB, Self::Maximum1MiB];

    /// Returns the canonical lowercase snake-case spelling for this ceiling preset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Minimum256B => "minimum_256b",
            Self::Standard64KiB => "standard_64kib",
            Self::Maximum1MiB => "maximum_1mib",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=3_u8`) for this ceiling preset.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Minimum256B => 1_u8,
            Self::Standard64KiB => 2_u8,
            Self::Maximum1MiB => 3_u8,
        }
    }

    /// Returns the exact validated byte ceiling associated with this preset (`256`, `65_536`, or `1_048_576`).
    #[must_use]
    pub const fn max_bytes(self) -> u32 {
        match self {
            Self::Minimum256B => MIN_SETTINGS_DOCUMENT_BYTES,
            Self::Standard64KiB => STANDARD_SETTINGS_DOCUMENT_BYTES,
            Self::Maximum1MiB => MAX_SETTINGS_DOCUMENT_BYTES,
        }
    }

    /// Admits canonical boundary text into [`SettingsDocumentCeilingPreset`].
    pub fn try_from_name(name: &str) -> SettingsDocumentCeilingPresetAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, name)
    }

    /// Admits a nonzero boundary wire code into [`SettingsDocumentCeilingPreset`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsDocumentCeilingPresetAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, wire_code)
    }
}

impl TryFrom<&str> for SettingsDocumentCeilingPreset {
    type Error = SettingsCatalogueError;

    fn try_from(value: &str) -> SettingsDocumentCeilingPresetAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsDocumentCeilingPreset {
    type Error = SettingsCatalogueError;

    fn try_from(value: u8) -> SettingsDocumentCeilingPresetAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
