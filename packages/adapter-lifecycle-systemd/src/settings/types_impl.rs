//! Closed-set identifier methods and `SystemdLifecycleSettings` read-only accessors for [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecyclePrivilegeScope,
    LifecycleRestartPolicy, LifecycleUnitName,
};

use super::interface::{
    SYSTEMD_FORBID_SHELL_UNIT_EXECUTION, SYSTEMD_LIFECYCLE_HOST_PLATFORM,
    SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER, SYSTEMD_REQUIRE_NO_NEW_PRIVILEGES,
    SYSTEMD_REQUIRE_PRIVATE_TMP, SYSTEMD_SETTINGS_SCHEMA_VERSION, SystemdLifecycleSettings,
    SystemdLifecycleSettingsError, SystemdSettingsDomain, SystemdSettingsDomainAdmissionReturn,
    SystemdSettingsField, SystemdSettingsFieldAdmissionReturn, SystemdSettingsSchemaVersion,
    SystemdSettingsSchemaVersionAdmissionReturn, SystemdSettingsValueKind,
    SystemdSettingsValueKindAdmissionReturn,
};

impl SystemdSettingsDomain {
    /// All closed [`SystemdSettingsDomain`] variants in strictly ascending `Ord` and `wire_code` order.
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

    /// Admits an exact canonical spelling into [`SystemdSettingsDomain`], failing closed on unrecognized input (`XA-01`).
    pub fn try_from_name(name: &str) -> SystemdSettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
            domain: Self::Domain,
        })
    }

    /// Admits a distinct nonzero wire code into [`SystemdSettingsDomain`], failing closed on `0_u8` or unknown codes (`XA-01`).
    pub fn try_from_wire_code(wire_code: u8) -> SystemdSettingsDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::SchemaVersion),
            3_u8 => Ok(Self::SettingField),
            4_u8 => Ok(Self::ValueKind),
            _ => Err(SystemdLifecycleSettingsError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for SystemdSettingsDomain {
    type Error = SystemdLifecycleSettingsError;

    fn try_from(value: &str) -> SystemdSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SystemdSettingsDomain {
    type Error = SystemdLifecycleSettingsError;

    fn try_from(value: u8) -> SystemdSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SystemdSettingsSchemaVersion {
    /// All closed [`SystemdSettingsSchemaVersion`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => SYSTEMD_SETTINGS_SCHEMA_VERSION,
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8`) of `self`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits an exact canonical spelling into [`SystemdSettingsSchemaVersion`], failing closed on unrecognized input (`XA-01`).
    pub fn try_from_name(name: &str) -> SystemdSettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
            domain: SystemdSettingsDomain::SchemaVersion,
        })
    }

    /// Admits a distinct nonzero wire code into [`SystemdSettingsSchemaVersion`], failing closed on `0_u8` or unknown codes (`XA-01`).
    pub fn try_from_wire_code(wire_code: u8) -> SystemdSettingsSchemaVersionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::V1),
            _ => Err(SystemdLifecycleSettingsError::UnknownWireCode {
                domain: SystemdSettingsDomain::SchemaVersion,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for SystemdSettingsSchemaVersion {
    type Error = SystemdLifecycleSettingsError;

    fn try_from(value: &str) -> SystemdSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SystemdSettingsSchemaVersion {
    type Error = SystemdLifecycleSettingsError;

    fn try_from(value: u8) -> SystemdSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SystemdSettingsField {
    /// All closed [`SystemdSettingsField`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 13] = [
        Self::SchemaVersion,
        Self::UnitNamespace,
        Self::LockRootDir,
        Self::UnitFileRootDir,
        Self::AllowedPrivilegeScopes,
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
            Self::UnitNamespace => "unit_namespace",
            Self::LockRootDir => "lock_root_dir",
            Self::UnitFileRootDir => "unit_file_root_dir",
            Self::AllowedPrivilegeScopes => "allowed_privilege_scopes",
            Self::AllowedLockScopes => "allowed_lock_scopes",
            Self::DefaultRestartPolicy => "default_restart_policy",
            Self::LockLeaseTtlMillis => "lock_lease_ttl_millis",
            Self::SupervisorDeadlineMillis => "supervisor_deadline_millis",
            Self::ShutdownGraceMillis => "systemctl_shutdown_grace_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBaseBackoffMillis => "retry_base_backoff_millis",
            Self::RetryMaxBackoffMillis => "retry_max_backoff_millis",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=13_u8`) of `self`.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::UnitNamespace => 2_u8,
            Self::LockRootDir => 3_u8,
            Self::UnitFileRootDir => 4_u8,
            Self::AllowedPrivilegeScopes => 5_u8,
            Self::AllowedLockScopes => 6_u8,
            Self::DefaultRestartPolicy => 7_u8,
            Self::LockLeaseTtlMillis => 8_u8,
            Self::SupervisorDeadlineMillis => 9_u8,
            Self::ShutdownGraceMillis => 10_u8,
            Self::MaxRetryAttempts => 11_u8,
            Self::RetryBaseBackoffMillis => 12_u8,
            Self::RetryMaxBackoffMillis => 13_u8,
        }
    }

    /// Admits an exact canonical JSON key spelling into [`SystemdSettingsField`], failing closed on unknown keys (`XA-01`).
    pub fn try_from_name(name: &str) -> SystemdSettingsFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
            domain: SystemdSettingsDomain::SettingField,
        })
    }

    /// Admits a distinct nonzero wire code into [`SystemdSettingsField`], failing closed on `0_u8` or unknown codes (`XA-01`).
    pub fn try_from_wire_code(wire_code: u8) -> SystemdSettingsFieldAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::UnitNamespace),
            3_u8 => Ok(Self::LockRootDir),
            4_u8 => Ok(Self::UnitFileRootDir),
            5_u8 => Ok(Self::AllowedPrivilegeScopes),
            6_u8 => Ok(Self::AllowedLockScopes),
            7_u8 => Ok(Self::DefaultRestartPolicy),
            8_u8 => Ok(Self::LockLeaseTtlMillis),
            9_u8 => Ok(Self::SupervisorDeadlineMillis),
            10_u8 => Ok(Self::ShutdownGraceMillis),
            11_u8 => Ok(Self::MaxRetryAttempts),
            12_u8 => Ok(Self::RetryBaseBackoffMillis),
            13_u8 => Ok(Self::RetryMaxBackoffMillis),
            _ => Err(SystemdLifecycleSettingsError::UnknownWireCode {
                domain: SystemdSettingsDomain::SettingField,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for SystemdSettingsField {
    type Error = SystemdLifecycleSettingsError;

    fn try_from(value: &str) -> SystemdSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SystemdSettingsField {
    type Error = SystemdLifecycleSettingsError;

    fn try_from(value: u8) -> SystemdSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SystemdSettingsValueKind {
    /// All closed [`SystemdSettingsValueKind`] variants in strictly ascending `Ord` and `wire_code` order.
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

    /// Admits an exact canonical spelling into [`SystemdSettingsValueKind`], failing closed on unrecognized input (`XA-01`).
    pub fn try_from_name(name: &str) -> SystemdSettingsValueKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
            domain: SystemdSettingsDomain::ValueKind,
        })
    }

    /// Admits a distinct nonzero wire code into [`SystemdSettingsValueKind`], failing closed on `0_u8` or unknown codes (`XA-01`).
    pub fn try_from_wire_code(wire_code: u8) -> SystemdSettingsValueKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Object),
            2_u8 => Ok(Self::String),
            3_u8 => Ok(Self::UnsignedInteger),
            4_u8 => Ok(Self::StringArray),
            _ => Err(SystemdLifecycleSettingsError::UnknownWireCode {
                domain: SystemdSettingsDomain::ValueKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for SystemdSettingsValueKind {
    type Error = SystemdLifecycleSettingsError;

    fn try_from(value: &str) -> SystemdSettingsValueKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SystemdSettingsValueKind {
    type Error = SystemdLifecycleSettingsError;

    fn try_from(value: u8) -> SystemdSettingsValueKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SystemdLifecycleSettings {
    /// Returns the fixed non-configurable lifecycle member identifier (`LifecycleIdentifier::Systemd`).
    #[must_use]
    pub const fn member_id(&self) -> LifecycleIdentifier {
        SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER
    }

    /// Returns the fixed non-configurable host platform (`LifecycleHostPlatform::Linux`).
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        SYSTEMD_LIFECYCLE_HOST_PLATFORM
    }

    /// Returns the fixed non-widening `PrivateTmp=yes` invariant (`true`).
    #[must_use]
    pub const fn require_private_tmp(&self) -> bool {
        SYSTEMD_REQUIRE_PRIVATE_TMP
    }

    /// Returns the fixed non-widening `NoNewPrivileges=yes` invariant (`true`).
    #[must_use]
    pub const fn require_no_new_privileges(&self) -> bool {
        SYSTEMD_REQUIRE_NO_NEW_PRIVILEGES
    }

    /// Returns the fixed non-widening direct-exec-only invariant (`true`).
    #[must_use]
    pub const fn forbid_shell_unit_execution(&self) -> bool {
        SYSTEMD_FORBID_SHELL_UNIT_EXECUTION
    }

    /// Returns the admitted configuration schema version.
    #[must_use]
    pub const fn schema_version(&self) -> SystemdSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the validated `systemd` unit namespace prefix.
    #[must_use]
    pub const fn unit_namespace(&self) -> &LifecycleUnitName {
        &self.unit_namespace
    }

    /// Returns the validated canonical POSIX absolute lock root directory path.
    #[must_use]
    pub fn lock_root_dir(&self) -> &str {
        self.lock_root_dir.as_str()
    }

    /// Returns the validated canonical POSIX absolute `systemd` unit-file root directory path.
    #[must_use]
    pub fn unit_file_root_dir(&self) -> &str {
        self.unit_file_root_dir.as_str()
    }

    /// Returns the non-empty admitted privilege scope set.
    #[must_use]
    pub const fn allowed_privilege_scopes(&self) -> &BTreeSet<LifecyclePrivilegeScope> {
        &self.allowed_privilege_scopes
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

    /// Returns the graceful `systemd` stop interval in milliseconds.
    #[must_use]
    pub const fn systemctl_shutdown_grace_millis(&self) -> u64 {
        self.systemctl_shutdown_grace_millis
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
