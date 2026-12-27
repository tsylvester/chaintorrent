//! Closed-set identifier implementations (`ALL`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `Display`, `TryFrom`) for [`super`].

use std::fmt;

use super::interface::{
    BandwidthLimitMode, BandwidthLimitModeAdmissionReturn, IdleCpuLimitMode,
    IdleCpuLimitModeAdmissionReturn, OwnedSeedHostSettingsDomain,
    OwnedSeedHostSettingsDomainAdmissionReturn, OwnedSeedHostSettingsError,
    OwnedSeedHostSettingsField, OwnedSeedHostSettingsFieldAdmissionReturn,
    OwnedSeedHostSettingsSchemaVersion, OwnedSeedHostSettingsSchemaVersionAdmissionReturn,
    ScheduleDayOfWeek, ScheduleDayOfWeekAdmissionReturn,
};

fn admit_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: OwnedSeedHostSettingsDomain,
    name: &str,
) -> Result<T, OwnedSeedHostSettingsError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(OwnedSeedHostSettingsError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: OwnedSeedHostSettingsDomain,
    wire_code: u8,
) -> Result<T, OwnedSeedHostSettingsError> {
    for &variant in all {
        if wire_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(OwnedSeedHostSettingsError::UnknownWireCode { domain, wire_code })
}

impl OwnedSeedHostSettingsDomain {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::SchemaVersion,
        Self::Field,
        Self::ScheduleDay,
        Self::BandwidthLimitMode,
        Self::IdleCpuLimitMode,
    ];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::Field => "field",
            Self::ScheduleDay => "schedule_day",
            Self::BandwidthLimitMode => "bandwidth_limit_mode",
            Self::IdleCpuLimitMode => "idle_cpu_limit_mode",
        }
    }

    /// Admits a canonical domain spelling or fails closed.
    pub fn try_from_name(name: &str) -> OwnedSeedHostSettingsDomainAdmissionReturn {
        admit_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Returns the distinct nonzero `u8` wire code of this domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::Field => 3_u8,
            Self::ScheduleDay => 4_u8,
            Self::BandwidthLimitMode => 5_u8,
            Self::IdleCpuLimitMode => 6_u8,
        }
    }

    /// Admits a nonzero domain wire code or fails closed.
    pub fn try_from_wire_code(wire_code: u8) -> OwnedSeedHostSettingsDomainAdmissionReturn {
        admit_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl fmt::Display for OwnedSeedHostSettingsDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for OwnedSeedHostSettingsDomain {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: &str) -> OwnedSeedHostSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OwnedSeedHostSettingsDomain {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: u8) -> OwnedSeedHostSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl OwnedSeedHostSettingsSchemaVersion {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case spelling of this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits a canonical schema-version spelling or fails closed.
    pub fn try_from_name(name: &str) -> OwnedSeedHostSettingsSchemaVersionAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            OwnedSeedHostSettingsDomain::SchemaVersion,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of this schema version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a nonzero schema-version wire code or fails closed.
    pub fn try_from_wire_code(wire_code: u8) -> OwnedSeedHostSettingsSchemaVersionAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            OwnedSeedHostSettingsDomain::SchemaVersion,
            wire_code,
        )
    }
}

impl fmt::Display for OwnedSeedHostSettingsSchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for OwnedSeedHostSettingsSchemaVersion {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: &str) -> OwnedSeedHostSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OwnedSeedHostSettingsSchemaVersion {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: u8) -> OwnedSeedHostSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl OwnedSeedHostSettingsField {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 27] = [
        Self::SchemaVersion,
        Self::AuthorityScope,
        Self::AdmittedOperations,
        Self::AdmittedObjectRoles,
        Self::AdmittedHoldingKinds,
        Self::MaxCapacityQuota,
        Self::CiphertextStoreRoot,
        Self::CapacityQuota,
        Self::QuotaMode,
        Self::QuotaMaxBytes,
        Self::EvictionPolicy,
        Self::VoluntaryHoldingPolicy,
        Self::DefaultSeedingDirective,
        Self::UploadBandwidthLimit,
        Self::DownloadBandwidthLimit,
        Self::BandwidthMode,
        Self::BandwidthBytesPerSec,
        Self::IdleCpuLimit,
        Self::IdleCpuMode,
        Self::IdleCpuMaxPercent,
        Self::ScheduleWindows,
        Self::ScheduleDays,
        Self::ScheduleStartMinuteUtc,
        Self::ScheduleEndMinuteUtc,
        Self::PauseOnBattery,
        Self::PauseOnMeteredConnection,
        Self::CallDeadlineMillis,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::AuthorityScope => "authority_scope",
            Self::AdmittedOperations => "admitted_operations",
            Self::AdmittedObjectRoles => "admitted_object_roles",
            Self::AdmittedHoldingKinds => "admitted_holding_kinds",
            Self::MaxCapacityQuota => "max_capacity_quota",
            Self::CiphertextStoreRoot => "ciphertext_store_root",
            Self::CapacityQuota => "capacity_quota",
            Self::QuotaMode => "quota_mode",
            Self::QuotaMaxBytes => "quota_max_bytes",
            Self::EvictionPolicy => "eviction_policy",
            Self::VoluntaryHoldingPolicy => "voluntary_holding_policy",
            Self::DefaultSeedingDirective => "default_seeding_directive",
            Self::UploadBandwidthLimit => "upload_bandwidth_limit",
            Self::DownloadBandwidthLimit => "download_bandwidth_limit",
            Self::BandwidthMode => "bandwidth_mode",
            Self::BandwidthBytesPerSec => "bandwidth_bytes_per_sec",
            Self::IdleCpuLimit => "idle_cpu_limit",
            Self::IdleCpuMode => "idle_cpu_mode",
            Self::IdleCpuMaxPercent => "idle_cpu_max_percent",
            Self::ScheduleWindows => "schedule_windows",
            Self::ScheduleDays => "schedule_days",
            Self::ScheduleStartMinuteUtc => "schedule_start_minute_utc",
            Self::ScheduleEndMinuteUtc => "schedule_end_minute_utc",
            Self::PauseOnBattery => "pause_on_battery",
            Self::PauseOnMeteredConnection => "pause_on_metered_connection",
            Self::CallDeadlineMillis => "call_deadline_millis",
        }
    }

    /// Admits a canonical field key spelling or fails closed.
    pub fn try_from_name(name: &str) -> OwnedSeedHostSettingsFieldAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            OwnedSeedHostSettingsDomain::Field,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of this field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::AuthorityScope => 2_u8,
            Self::AdmittedOperations => 3_u8,
            Self::AdmittedObjectRoles => 4_u8,
            Self::AdmittedHoldingKinds => 5_u8,
            Self::MaxCapacityQuota => 6_u8,
            Self::CiphertextStoreRoot => 7_u8,
            Self::CapacityQuota => 8_u8,
            Self::QuotaMode => 9_u8,
            Self::QuotaMaxBytes => 10_u8,
            Self::EvictionPolicy => 11_u8,
            Self::VoluntaryHoldingPolicy => 12_u8,
            Self::DefaultSeedingDirective => 13_u8,
            Self::UploadBandwidthLimit => 14_u8,
            Self::DownloadBandwidthLimit => 15_u8,
            Self::BandwidthMode => 16_u8,
            Self::BandwidthBytesPerSec => 17_u8,
            Self::IdleCpuLimit => 18_u8,
            Self::IdleCpuMode => 19_u8,
            Self::IdleCpuMaxPercent => 20_u8,
            Self::ScheduleWindows => 21_u8,
            Self::ScheduleDays => 22_u8,
            Self::ScheduleStartMinuteUtc => 23_u8,
            Self::ScheduleEndMinuteUtc => 24_u8,
            Self::PauseOnBattery => 25_u8,
            Self::PauseOnMeteredConnection => 26_u8,
            Self::CallDeadlineMillis => 27_u8,
        }
    }

    /// Admits a nonzero field wire code or fails closed.
    pub fn try_from_wire_code(wire_code: u8) -> OwnedSeedHostSettingsFieldAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            OwnedSeedHostSettingsDomain::Field,
            wire_code,
        )
    }
}

impl fmt::Display for OwnedSeedHostSettingsField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for OwnedSeedHostSettingsField {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: &str) -> OwnedSeedHostSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OwnedSeedHostSettingsField {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: u8) -> OwnedSeedHostSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ScheduleDayOfWeek {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::Monday,
        Self::Tuesday,
        Self::Wednesday,
        Self::Thursday,
        Self::Friday,
        Self::Saturday,
        Self::Sunday,
    ];

    /// Returns the canonical lowercase snake-case spelling of this weekday.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Monday => "monday",
            Self::Tuesday => "tuesday",
            Self::Wednesday => "wednesday",
            Self::Thursday => "thursday",
            Self::Friday => "friday",
            Self::Saturday => "saturday",
            Self::Sunday => "sunday",
        }
    }

    /// Admits a canonical weekday spelling or fails closed.
    pub fn try_from_name(name: &str) -> ScheduleDayOfWeekAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            OwnedSeedHostSettingsDomain::ScheduleDay,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of this weekday.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Monday => 1_u8,
            Self::Tuesday => 2_u8,
            Self::Wednesday => 3_u8,
            Self::Thursday => 4_u8,
            Self::Friday => 5_u8,
            Self::Saturday => 6_u8,
            Self::Sunday => 7_u8,
        }
    }

    /// Admits a nonzero weekday wire code or fails closed.
    pub fn try_from_wire_code(wire_code: u8) -> ScheduleDayOfWeekAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            OwnedSeedHostSettingsDomain::ScheduleDay,
            wire_code,
        )
    }
}

impl fmt::Display for ScheduleDayOfWeek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for ScheduleDayOfWeek {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: &str) -> ScheduleDayOfWeekAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ScheduleDayOfWeek {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: u8) -> ScheduleDayOfWeekAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BandwidthLimitMode {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Unlimited, Self::BoundedBytesPerSec];

    /// Returns the canonical lowercase snake-case spelling of this bandwidth mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unlimited => "unlimited",
            Self::BoundedBytesPerSec => "bounded_bytes_per_sec",
        }
    }

    /// Admits a canonical bandwidth-mode spelling or fails closed.
    pub fn try_from_name(name: &str) -> BandwidthLimitModeAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            OwnedSeedHostSettingsDomain::BandwidthLimitMode,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of this bandwidth mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unlimited => 1_u8,
            Self::BoundedBytesPerSec => 2_u8,
        }
    }

    /// Admits a nonzero bandwidth-mode wire code or fails closed.
    pub fn try_from_wire_code(wire_code: u8) -> BandwidthLimitModeAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            OwnedSeedHostSettingsDomain::BandwidthLimitMode,
            wire_code,
        )
    }
}

impl fmt::Display for BandwidthLimitMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for BandwidthLimitMode {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: &str) -> BandwidthLimitModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BandwidthLimitMode {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: u8) -> BandwidthLimitModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IdleCpuLimitMode {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Unlimited, Self::BoundedPercent];

    /// Returns the canonical lowercase snake-case spelling of this idle-CPU mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unlimited => "unlimited",
            Self::BoundedPercent => "bounded_percent",
        }
    }

    /// Admits a canonical idle-CPU-mode spelling or fails closed.
    pub fn try_from_name(name: &str) -> IdleCpuLimitModeAdmissionReturn {
        admit_name(
            &Self::ALL,
            Self::name,
            OwnedSeedHostSettingsDomain::IdleCpuLimitMode,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of this idle-CPU mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unlimited => 1_u8,
            Self::BoundedPercent => 2_u8,
        }
    }

    /// Admits a nonzero idle-CPU-mode wire code or fails closed.
    pub fn try_from_wire_code(wire_code: u8) -> IdleCpuLimitModeAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            Self::wire_code,
            OwnedSeedHostSettingsDomain::IdleCpuLimitMode,
            wire_code,
        )
    }
}

impl fmt::Display for IdleCpuLimitMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<&str> for IdleCpuLimitMode {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: &str) -> IdleCpuLimitModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IdleCpuLimitMode {
    type Error = OwnedSeedHostSettingsError;

    fn try_from(value: u8) -> IdleCpuLimitModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
