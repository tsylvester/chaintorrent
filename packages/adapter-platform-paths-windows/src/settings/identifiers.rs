//! Closed-set identifier implementations (`ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, and `TryFrom` delegations) for [`super`].

use super::interface::{
    WindowsCallBoundsKey, WindowsCallBoundsKeyAdmissionReturn, WindowsOverridePathRejectionReason,
    WindowsOverridePathRejectionReasonAdmissionReturn, WindowsPlatformPathsSettingsDomain,
    WindowsPlatformPathsSettingsDomainAdmissionReturn, WindowsPlatformPathsSettingsError,
    WindowsSettingsTopLevelKey, WindowsSettingsTopLevelKeyAdmissionReturn,
};

impl WindowsPlatformPathsSettingsDomain {
    /// All closed-set domain variants in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::SettingsDomain,
        Self::TopLevelKey,
        Self::CallBoundsKey,
        Self::OverridePathRejectionReason,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettingsDomain => "settings_domain",
            Self::TopLevelKey => "top_level_key",
            Self::CallBoundsKey => "call_bounds_key",
            Self::OverridePathRejectionReason => "override_path_rejection_reason",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) of this domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SettingsDomain => 1,
            Self::TopLevelKey => 2,
            Self::CallBoundsKey => 3,
            Self::OverridePathRejectionReason => 4,
        }
    }

    /// Admits a canonical domain spelling fail-closed.
    pub fn try_from_name(name: &str) -> WindowsPlatformPathsSettingsDomainAdmissionReturn {
        match name {
            "settings_domain" => Ok(Self::SettingsDomain),
            "top_level_key" => Ok(Self::TopLevelKey),
            "call_bounds_key" => Ok(Self::CallBoundsKey),
            "override_path_rejection_reason" => Ok(Self::OverridePathRejectionReason),
            _ => Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName {
                domain: Self::SettingsDomain,
            }),
        }
    }

    /// Admits a nonzero `1_u8..=4_u8` domain wire code fail-closed (`0_u8` reserved and refused).
    pub fn try_from_wire_code(wire_code: u8) -> WindowsPlatformPathsSettingsDomainAdmissionReturn {
        match wire_code {
            1 => Ok(Self::SettingsDomain),
            2 => Ok(Self::TopLevelKey),
            3 => Ok(Self::CallBoundsKey),
            4 => Ok(Self::OverridePathRejectionReason),
            _ => Err(WindowsPlatformPathsSettingsError::UnknownWireCode {
                domain: Self::SettingsDomain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsPlatformPathsSettingsDomain {
    type Error = WindowsPlatformPathsSettingsError;

    fn try_from(value: &str) -> WindowsPlatformPathsSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsPlatformPathsSettingsDomain {
    type Error = WindowsPlatformPathsSettingsError;

    fn try_from(value: u8) -> WindowsPlatformPathsSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WindowsSettingsTopLevelKey {
    /// All admitted top-level JSON keys in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::SchemaVersion,
        Self::MaxPathBytes,
        Self::CallBounds,
        Self::StoreRootOverrides,
    ];

    /// Returns the canonical lowercase snake-case JSON key name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::MaxPathBytes => "max_path_bytes",
            Self::CallBounds => "call_bounds",
            Self::StoreRootOverrides => "store_root_overrides",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) of this top-level key.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1,
            Self::MaxPathBytes => 2,
            Self::CallBounds => 3,
            Self::StoreRootOverrides => 4,
        }
    }

    /// Admits a canonical top-level JSON key spelling fail-closed.
    pub fn try_from_name(name: &str) -> WindowsSettingsTopLevelKeyAdmissionReturn {
        match name {
            "schema_version" => Ok(Self::SchemaVersion),
            "max_path_bytes" => Ok(Self::MaxPathBytes),
            "call_bounds" => Ok(Self::CallBounds),
            "store_root_overrides" => Ok(Self::StoreRootOverrides),
            _ => Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName {
                domain: WindowsPlatformPathsSettingsDomain::TopLevelKey,
            }),
        }
    }

    /// Admits a nonzero `1_u8..=4_u8` top-level key wire code fail-closed (`0_u8` reserved and refused).
    pub fn try_from_wire_code(wire_code: u8) -> WindowsSettingsTopLevelKeyAdmissionReturn {
        match wire_code {
            1 => Ok(Self::SchemaVersion),
            2 => Ok(Self::MaxPathBytes),
            3 => Ok(Self::CallBounds),
            4 => Ok(Self::StoreRootOverrides),
            _ => Err(WindowsPlatformPathsSettingsError::UnknownWireCode {
                domain: WindowsPlatformPathsSettingsDomain::TopLevelKey,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsSettingsTopLevelKey {
    type Error = WindowsPlatformPathsSettingsError;

    fn try_from(value: &str) -> WindowsSettingsTopLevelKeyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsSettingsTopLevelKey {
    type Error = WindowsPlatformPathsSettingsError;

    fn try_from(value: u8) -> WindowsSettingsTopLevelKeyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WindowsCallBoundsKey {
    /// All admitted `call_bounds` JSON keys in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::DeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBaseBackoffMillis,
        Self::RetryableTransientFailures,
    ];

    /// Returns the canonical lowercase snake-case `call_bounds` key name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeadlineMillis => "deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryableTransientFailures => "retryable_transient_failures",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) of this `call_bounds` key.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeadlineMillis => 1,
            Self::MaxRetryAttempts => 2,
            Self::RetryBaseBackoffMillis => 3,
            Self::RetryableTransientFailures => 4,
        }
    }

    /// Admits a canonical `call_bounds` JSON key spelling fail-closed.
    pub fn try_from_name(name: &str) -> WindowsCallBoundsKeyAdmissionReturn {
        match name {
            "deadline_millis" => Ok(Self::DeadlineMillis),
            "max_retry_attempts" => Ok(Self::MaxRetryAttempts),
            "retry_base_backoff_millis" => Ok(Self::RetryBaseBackoffMillis),
            "retryable_transient_failures" => Ok(Self::RetryableTransientFailures),
            _ => Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName {
                domain: WindowsPlatformPathsSettingsDomain::CallBoundsKey,
            }),
        }
    }

    /// Admits a nonzero `1_u8..=4_u8` `call_bounds` key wire code fail-closed (`0_u8` reserved and refused).
    pub fn try_from_wire_code(wire_code: u8) -> WindowsCallBoundsKeyAdmissionReturn {
        match wire_code {
            1 => Ok(Self::DeadlineMillis),
            2 => Ok(Self::MaxRetryAttempts),
            3 => Ok(Self::RetryBaseBackoffMillis),
            4 => Ok(Self::RetryableTransientFailures),
            _ => Err(WindowsPlatformPathsSettingsError::UnknownWireCode {
                domain: WindowsPlatformPathsSettingsDomain::CallBoundsKey,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsCallBoundsKey {
    type Error = WindowsPlatformPathsSettingsError;

    fn try_from(value: &str) -> WindowsCallBoundsKeyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsCallBoundsKey {
    type Error = WindowsPlatformPathsSettingsError;

    fn try_from(value: u8) -> WindowsCallBoundsKeyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WindowsOverridePathRejectionReason {
    /// All override-path rejection reasons in strictly ascending derived `Ord` and `wire_code` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::EmptyPath,
        Self::NotWindowsAbsolute,
        Self::ContainsNulByte,
        Self::ContainsControlCharacter,
        Self::ContainsNonCanonicalSegment,
        Self::RootDirectoryForbidden,
        Self::ExceedsPathByteLimit,
    ];

    /// Returns the canonical lowercase snake-case rejection reason spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EmptyPath => "empty_path",
            Self::NotWindowsAbsolute => "not_windows_absolute",
            Self::ContainsNulByte => "contains_nul_byte",
            Self::ContainsControlCharacter => "contains_control_character",
            Self::ContainsNonCanonicalSegment => "contains_non_canonical_segment",
            Self::RootDirectoryForbidden => "root_directory_forbidden",
            Self::ExceedsPathByteLimit => "exceeds_path_byte_limit",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=7_u8`) of this rejection reason.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EmptyPath => 1,
            Self::NotWindowsAbsolute => 2,
            Self::ContainsNulByte => 3,
            Self::ContainsControlCharacter => 4,
            Self::ContainsNonCanonicalSegment => 5,
            Self::RootDirectoryForbidden => 6,
            Self::ExceedsPathByteLimit => 7,
        }
    }

    /// Admits a canonical rejection reason spelling fail-closed.
    pub fn try_from_name(name: &str) -> WindowsOverridePathRejectionReasonAdmissionReturn {
        match name {
            "empty_path" => Ok(Self::EmptyPath),
            "not_windows_absolute" => Ok(Self::NotWindowsAbsolute),
            "contains_nul_byte" => Ok(Self::ContainsNulByte),
            "contains_control_character" => Ok(Self::ContainsControlCharacter),
            "contains_non_canonical_segment" => Ok(Self::ContainsNonCanonicalSegment),
            "root_directory_forbidden" => Ok(Self::RootDirectoryForbidden),
            "exceeds_path_byte_limit" => Ok(Self::ExceedsPathByteLimit),
            _ => Err(WindowsPlatformPathsSettingsError::UnknownIdentifierName {
                domain: WindowsPlatformPathsSettingsDomain::OverridePathRejectionReason,
            }),
        }
    }

    /// Admits a nonzero `1_u8..=7_u8` rejection reason wire code fail-closed (`0_u8` reserved and refused).
    pub fn try_from_wire_code(wire_code: u8) -> WindowsOverridePathRejectionReasonAdmissionReturn {
        match wire_code {
            1 => Ok(Self::EmptyPath),
            2 => Ok(Self::NotWindowsAbsolute),
            3 => Ok(Self::ContainsNulByte),
            4 => Ok(Self::ContainsControlCharacter),
            5 => Ok(Self::ContainsNonCanonicalSegment),
            6 => Ok(Self::RootDirectoryForbidden),
            7 => Ok(Self::ExceedsPathByteLimit),
            _ => Err(WindowsPlatformPathsSettingsError::UnknownWireCode {
                domain: WindowsPlatformPathsSettingsDomain::OverridePathRejectionReason,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsOverridePathRejectionReason {
    type Error = WindowsPlatformPathsSettingsError;

    fn try_from(value: &str) -> WindowsOverridePathRejectionReasonAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsOverridePathRejectionReason {
    type Error = WindowsPlatformPathsSettingsError;

    fn try_from(value: u8) -> WindowsOverridePathRejectionReasonAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
