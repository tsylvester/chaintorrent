//! Closed-set identifier `ALL`, `name`, `version_number`, `try_from_name`, `try_from_version_number`, and `TryFrom` implementations for [`super`].

use super::interface::{
    Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsJsonType,
    Aes256GcmAtRestSettingsSchemaVersion, Aes256GcmSettingsFieldAdmissionReturn,
    Aes256GcmSettingsJsonTypeAdmissionReturn, Aes256GcmSettingsSchemaVersionAdmissionReturn,
    MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES, MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
};

const _: () =
    assert!(MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS == Aes256GcmAtRestSettingsField::ALL.len());

impl Aes256GcmAtRestSettingsSchemaVersion {
    /// Complete ordered array of all closed schema-version variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Numeric version identifier for this schema version (`1_u32` for `V1`).
    #[must_use]
    pub const fn version_number(self) -> u32 {
        match self {
            Self::V1 => 1_u32,
        }
    }

    /// Admits boundary text into its owning [`Aes256GcmAtRestSettingsSchemaVersion`] variant.
    pub fn try_from_name(name: &str) -> Aes256GcmSettingsSchemaVersionAdmissionReturn {
        if name.len() > MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES {
            return Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
                field: None,
                actual_bytes: name.len(),
                max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
            });
        }
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(Aes256GcmAtRestSettingsError::UnknownSchemaVersionName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary numeric schema version into its owning [`Aes256GcmAtRestSettingsSchemaVersion`] variant.
    pub fn try_from_version_number(
        version_number: u32,
    ) -> Aes256GcmSettingsSchemaVersionAdmissionReturn {
        match version_number {
            1_u32 => Ok(Self::V1),
            other => Err(
                Aes256GcmAtRestSettingsError::UnsupportedSchemaVersionNumber {
                    version_number: other,
                },
            ),
        }
    }
}

impl TryFrom<&str> for Aes256GcmAtRestSettingsSchemaVersion {
    type Error = Aes256GcmAtRestSettingsError;

    fn try_from(value: &str) -> Aes256GcmSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u32> for Aes256GcmAtRestSettingsSchemaVersion {
    type Error = Aes256GcmAtRestSettingsError;

    fn try_from(value: u32) -> Aes256GcmSettingsSchemaVersionAdmissionReturn {
        Self::try_from_version_number(value)
    }
}

impl Aes256GcmAtRestSettingsField {
    /// Complete ordered array of all seven closed settings-field variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::SchemaVersion,
        Self::AllowedPurposes,
        Self::AllowedDeviceRoles,
        Self::AllowedOperations,
        Self::CallDeadlineMillis,
        Self::MaxPlaintextBytes,
        Self::MaxManagedKeySlots,
    ];

    /// Total canonical lowercase snake-case JSON key spelling for this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::AllowedPurposes => "allowed_purposes",
            Self::AllowedDeviceRoles => "allowed_device_roles",
            Self::AllowedOperations => "allowed_operations",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxPlaintextBytes => "max_plaintext_bytes",
            Self::MaxManagedKeySlots => "max_managed_key_slots",
        }
    }

    /// Admits boundary key text into its owning [`Aes256GcmAtRestSettingsField`] variant.
    pub fn try_from_name(name: &str) -> Aes256GcmSettingsFieldAdmissionReturn {
        if name.len() > MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES {
            return Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
                field: None,
                actual_bytes: name.len(),
                max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
            });
        }
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(Aes256GcmAtRestSettingsError::UnknownFieldName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for Aes256GcmAtRestSettingsField {
    type Error = Aes256GcmAtRestSettingsError;

    fn try_from(value: &str) -> Aes256GcmSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Aes256GcmAtRestSettingsJsonType {
    /// Complete ordered array of all four closed JSON value-kind variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Object,
        Self::String,
        Self::StringArray,
        Self::UnsignedInteger,
    ];

    /// Total canonical lowercase snake-case spelling for this JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::String => "string",
            Self::StringArray => "string_array",
            Self::UnsignedInteger => "unsigned_integer",
        }
    }

    /// Admits boundary text into its owning [`Aes256GcmAtRestSettingsJsonType`] variant.
    pub fn try_from_name(name: &str) -> Aes256GcmSettingsJsonTypeAdmissionReturn {
        if name.len() > MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES {
            return Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum {
                field: None,
                actual_bytes: name.len(),
                max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES,
            });
        }
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(Aes256GcmAtRestSettingsError::UnknownJsonTypeName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for Aes256GcmAtRestSettingsJsonType {
    type Error = Aes256GcmAtRestSettingsError;

    fn try_from(value: &str) -> Aes256GcmSettingsJsonTypeAdmissionReturn {
        Self::try_from_name(value)
    }
}
