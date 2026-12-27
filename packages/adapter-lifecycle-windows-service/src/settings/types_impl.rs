//! Closed-set identifier methods and `WindowsServiceLifecycleSettings` read-only accessors for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecyclePrivilegeScope,
    LifecycleRestartPolicy, LifecycleUnitName,
};

use super::interface::{
    WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP, WINDOWS_SERVICE_FORBID_SHELL_EXECUTION,
    WINDOWS_SERVICE_LIFECYCLE_HOST_PLATFORM, WINDOWS_SERVICE_LIFECYCLE_MEMBER_IDENTIFIER,
    WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_SCOPE, WINDOWS_SERVICE_REQUIRE_QUOTED_BINARY_PATH,
    WINDOWS_SERVICE_SETTINGS_SCHEMA_VERSION, WindowsServiceLifecycleSettings,
    WindowsServiceLifecycleSettingsError, WindowsServiceSettingsDomain,
    WindowsServiceSettingsDomainAdmissionReturn, WindowsServiceSettingsField,
    WindowsServiceSettingsFieldAdmissionReturn, WindowsServiceSettingsSchemaVersion,
    WindowsServiceSettingsSchemaVersionAdmissionReturn, WindowsServiceSettingsValueKind,
    WindowsServiceSettingsValueKindAdmissionReturn,
};

impl WindowsServiceSettingsDomain {
    /// All closed [`WindowsServiceSettingsDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::SchemaVersion,
        Self::SettingField,
        Self::ValueKind,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::SettingField => "setting_field",
            Self::ValueKind => "value_kind",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=4_u8`) of `self`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::SettingField => 3_u8,
            Self::ValueKind => 4_u8,
        }
    }

    /// Admits an exact canonical spelling into [`WindowsServiceSettingsDomain`], failing closed on unrecognized input (`XA-01`).
    pub fn try_from_name(name: &str) -> WindowsServiceSettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                domain: Self::Domain,
            },
        )
    }

    /// Admits a distinct nonzero wire code into [`WindowsServiceSettingsDomain`], failing closed on `0_u8` or unknown codes (`XA-01`).
    pub fn try_from_wire_code(wire_code: u8) -> WindowsServiceSettingsDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::SchemaVersion),
            3_u8 => Ok(Self::SettingField),
            4_u8 => Ok(Self::ValueKind),
            _ => Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsServiceSettingsDomain {
    type Error = WindowsServiceLifecycleSettingsError;

    fn try_from(value: &str) -> WindowsServiceSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsServiceSettingsDomain {
    type Error = WindowsServiceLifecycleSettingsError;

    fn try_from(value: u8) -> WindowsServiceSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WindowsServiceSettingsSchemaVersion {
    /// All closed [`WindowsServiceSettingsSchemaVersion`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => WINDOWS_SERVICE_SETTINGS_SCHEMA_VERSION,
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8`) of `self`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits an exact canonical spelling into [`WindowsServiceSettingsSchemaVersion`], failing closed on unrecognized input (`XA-01`).
    pub fn try_from_name(name: &str) -> WindowsServiceSettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                domain: WindowsServiceSettingsDomain::SchemaVersion,
            },
        )
    }

    /// Admits a distinct nonzero wire code into [`WindowsServiceSettingsSchemaVersion`], failing closed on `0_u8` or unknown codes (`XA-01`).
    pub fn try_from_wire_code(wire_code: u8) -> WindowsServiceSettingsSchemaVersionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::V1),
            _ => Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
                domain: WindowsServiceSettingsDomain::SchemaVersion,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsServiceSettingsSchemaVersion {
    type Error = WindowsServiceLifecycleSettingsError;

    fn try_from(value: &str) -> WindowsServiceSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsServiceSettingsSchemaVersion {
    type Error = WindowsServiceLifecycleSettingsError;

    fn try_from(value: u8) -> WindowsServiceSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WindowsServiceSettingsField {
    /// All closed [`WindowsServiceSettingsField`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 11] = [
        Self::SchemaVersion,
        Self::ServiceNamePrefix,
        Self::LockRootDir,
        Self::AllowedLockScopes,
        Self::DefaultRestartPolicy,
        Self::LockLeaseTtlMillis,
        Self::SupervisorDeadlineMillis,
        Self::ShutdownGraceMillis,
        Self::MaxRetryAttempts,
        Self::RetryBaseBackoffMillis,
        Self::RetryMaxBackoffMillis,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::ServiceNamePrefix => "service_name_prefix",
            Self::LockRootDir => "lock_root_dir",
            Self::AllowedLockScopes => "allowed_lock_scopes",
            Self::DefaultRestartPolicy => "default_restart_policy",
            Self::LockLeaseTtlMillis => "lock_lease_ttl_millis",
            Self::SupervisorDeadlineMillis => "supervisor_deadline_millis",
            Self::ShutdownGraceMillis => "scm_shutdown_grace_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryMaxBackoffMillis => "retry_max_backoff_millis",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=11_u8`) of `self`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::ServiceNamePrefix => 2_u8,
            Self::LockRootDir => 3_u8,
            Self::AllowedLockScopes => 4_u8,
            Self::DefaultRestartPolicy => 5_u8,
            Self::LockLeaseTtlMillis => 6_u8,
            Self::SupervisorDeadlineMillis => 7_u8,
            Self::ShutdownGraceMillis => 8_u8,
            Self::MaxRetryAttempts => 9_u8,
            Self::RetryBaseBackoffMillis => 10_u8,
            Self::RetryMaxBackoffMillis => 11_u8,
        }
    }

    /// Admits an exact canonical JSON key spelling into [`WindowsServiceSettingsField`], failing closed on unknown keys (`XA-01`).
    pub fn try_from_name(name: &str) -> WindowsServiceSettingsFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                domain: WindowsServiceSettingsDomain::SettingField,
            },
        )
    }

    /// Admits a distinct nonzero wire code into [`WindowsServiceSettingsField`], failing closed on `0_u8` or unknown codes (`XA-01`).
    pub fn try_from_wire_code(wire_code: u8) -> WindowsServiceSettingsFieldAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::ServiceNamePrefix),
            3_u8 => Ok(Self::LockRootDir),
            4_u8 => Ok(Self::AllowedLockScopes),
            5_u8 => Ok(Self::DefaultRestartPolicy),
            6_u8 => Ok(Self::LockLeaseTtlMillis),
            7_u8 => Ok(Self::SupervisorDeadlineMillis),
            8_u8 => Ok(Self::ShutdownGraceMillis),
            9_u8 => Ok(Self::MaxRetryAttempts),
            10_u8 => Ok(Self::RetryBaseBackoffMillis),
            11_u8 => Ok(Self::RetryMaxBackoffMillis),
            _ => Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
                domain: WindowsServiceSettingsDomain::SettingField,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsServiceSettingsField {
    type Error = WindowsServiceLifecycleSettingsError;

    fn try_from(value: &str) -> WindowsServiceSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsServiceSettingsField {
    type Error = WindowsServiceLifecycleSettingsError;

    fn try_from(value: u8) -> WindowsServiceSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WindowsServiceSettingsValueKind {
    /// All closed [`WindowsServiceSettingsValueKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::Object,
        Self::String,
        Self::UnsignedInteger,
        Self::StringArray,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::String => "string",
            Self::UnsignedInteger => "unsigned_integer",
            Self::StringArray => "string_array",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=4_u8`) of `self`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Object => 1_u8,
            Self::String => 2_u8,
            Self::UnsignedInteger => 3_u8,
            Self::StringArray => 4_u8,
        }
    }

    /// Admits an exact canonical spelling into [`WindowsServiceSettingsValueKind`], failing closed on unrecognized input (`XA-01`).
    pub fn try_from_name(name: &str) -> WindowsServiceSettingsValueKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(
            WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
                domain: WindowsServiceSettingsDomain::ValueKind,
            },
        )
    }

    /// Admits a distinct nonzero wire code into [`WindowsServiceSettingsValueKind`], failing closed on `0_u8` or unknown codes (`XA-01`).
    pub fn try_from_wire_code(wire_code: u8) -> WindowsServiceSettingsValueKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Object),
            2_u8 => Ok(Self::String),
            3_u8 => Ok(Self::UnsignedInteger),
            4_u8 => Ok(Self::StringArray),
            _ => Err(WindowsServiceLifecycleSettingsError::UnknownWireCode {
                domain: WindowsServiceSettingsDomain::ValueKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for WindowsServiceSettingsValueKind {
    type Error = WindowsServiceLifecycleSettingsError;

    fn try_from(value: &str) -> WindowsServiceSettingsValueKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WindowsServiceSettingsValueKind {
    type Error = WindowsServiceLifecycleSettingsError;

    fn try_from(value: u8) -> WindowsServiceSettingsValueKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WindowsServiceLifecycleSettings {
    /// Returns the fixed non-configurable lifecycle member identifier (`LifecycleIdentifier::WindowsService`).
    #[must_use]
    pub const fn member_id(&self) -> LifecycleIdentifier {
        WINDOWS_SERVICE_LIFECYCLE_MEMBER_IDENTIFIER
    }

    /// Returns the fixed non-configurable host platform (`LifecycleHostPlatform::Windows`).
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        WINDOWS_SERVICE_LIFECYCLE_HOST_PLATFORM
    }

    /// Returns the fixed non-configurable privilege scope (`LifecyclePrivilegeScope::SystemElevated`).
    #[must_use]
    pub const fn privilege_scope(&self) -> LifecyclePrivilegeScope {
        WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_SCOPE
    }

    /// Returns the fixed non-widening Session 0 non-interactive desktop invariant (`true`).
    #[must_use]
    pub const fn forbid_interactive_desktop(&self) -> bool {
        WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP
    }

    /// Returns the fixed non-widening quoted binary path invariant (`true`).
    #[must_use]
    pub const fn require_quoted_binary_path(&self) -> bool {
        WINDOWS_SERVICE_REQUIRE_QUOTED_BINARY_PATH
    }

    /// Returns the fixed non-widening direct-exec-only invariant (`true`).
    #[must_use]
    pub const fn forbid_shell_execution(&self) -> bool {
        WINDOWS_SERVICE_FORBID_SHELL_EXECUTION
    }

    /// Returns the admitted configuration schema version.
    #[must_use]
    pub const fn schema_version(&self) -> WindowsServiceSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the validated Windows SCM service-name prefix.
    #[must_use]
    pub const fn service_name_prefix(&self) -> &LifecycleUnitName {
        &self.service_name_prefix
    }

    /// Returns the validated canonical Windows absolute lock root directory path.
    #[must_use]
    pub fn lock_root_dir(&self) -> &str {
        self.lock_root_dir.as_str()
    }

    /// Returns the non-empty admitted lock scope set.
    #[must_use]
    pub const fn allowed_lock_scopes(&self) -> &BTreeSet<LifecycleLockScope> {
        &self.allowed_lock_scopes
    }

    /// Returns the default daemon restart policy.
    #[must_use]
    pub const fn default_restart_policy(&self) -> LifecycleRestartPolicy {
        self.default_restart_policy
    }

    /// Returns the single-instance lock lease TTL in milliseconds.
    #[must_use]
    pub const fn lock_lease_ttl_millis(&self) -> u64 {
        self.lock_lease_ttl_millis
    }

    /// Returns the supervisor IPC call deadline in milliseconds.
    #[must_use]
    pub const fn supervisor_deadline_millis(&self) -> u64 {
        self.supervisor_deadline_millis
    }

    /// Returns the graceful Windows SCM stop interval in milliseconds.
    #[must_use]
    pub const fn scm_shutdown_grace_millis(&self) -> u64 {
        self.scm_shutdown_grace_millis
    }

    /// Returns the bounded retry attempt count (`0..=3`).
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the initial retry backoff in milliseconds when retries are enabled.
    #[must_use]
    pub const fn retry_base_backoff_millis(&self) -> Option<u64> {
        self.retry_base_backoff_millis
    }

    /// Returns the maximum retry backoff in milliseconds when retries are enabled.
    #[must_use]
    pub const fn retry_max_backoff_millis(&self) -> Option<u64> {
        self.retry_max_backoff_millis
    }
}
