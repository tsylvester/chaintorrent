//! Closed-set `ALL` arrays, canonical spellings, wire codes, boundary admissions, and predicates for core catalogue identifiers in [`super`].

use super::interface_constants::{InternalIdentifierAdmissionReturn, SettingsDeclarationError};
use super::interface_identifiers::{
    SettingApplyModeIdentifier, SettingApplyModeIdentifierAdmissionReturn,
    SettingCategoryIdentifier, SettingCategoryIdentifierAdmissionReturn, SettingExposureIdentifier,
    SettingExposureIdentifierAdmissionReturn, SettingScopeIdentifier,
    SettingScopeIdentifierAdmissionReturn, SettingsDeclarationDomain,
    SettingsDeclarationDomainAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: SettingsDeclarationDomain,
    name: &str,
) -> InternalIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(SettingsDeclarationError::UnknownIdentifierName { domain })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: SettingsDeclarationDomain,
    wire_code: u8,
) -> InternalIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if wire_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(SettingsDeclarationError::UnknownWireCode { domain, wire_code })
}

impl SettingsDeclarationDomain {
    /// All `21` closed [`SettingsDeclarationDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 21] = [
        Self::Domain,
        Self::Setting,
        Self::Category,
        Self::Scope,
        Self::ApplyMode,
        Self::Exposure,
        Self::Surface,
        Self::NetworkProfile,
        Self::InstrumentationLevel,
        Self::TraceExportTarget,
        Self::LogLevel,
        Self::ConsentItem,
        Self::ConsentTraceOperation,
        Self::ForbiddenSetting,
        Self::ProtocolFixedField,
        Self::DocumentVersion,
        Self::BandwidthLimitMode,
        Self::IdleCpuLimitMode,
        Self::BoundField,
        Self::ValueDomain,
        Self::ShippedDefault,
    ];

    /// Returns the canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Setting => "setting",
            Self::Category => "category",
            Self::Scope => "scope",
            Self::ApplyMode => "apply_mode",
            Self::Exposure => "exposure",
            Self::Surface => "surface",
            Self::NetworkProfile => "network_profile",
            Self::InstrumentationLevel => "instrumentation_level",
            Self::TraceExportTarget => "trace_export_target",
            Self::LogLevel => "log_level",
            Self::ConsentItem => "consent_item",
            Self::ConsentTraceOperation => "consent_trace_operation",
            Self::ForbiddenSetting => "forbidden_setting",
            Self::ProtocolFixedField => "protocol_fixed_field",
            Self::DocumentVersion => "document_version",
            Self::BandwidthLimitMode => "bandwidth_limit_mode",
            Self::IdleCpuLimitMode => "idle_cpu_limit_mode",
            Self::BoundField => "bound_field",
            Self::ValueDomain => "value_domain",
            Self::ShippedDefault => "shipped_default",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=21_u8`) for this domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Setting => 2_u8,
            Self::Category => 3_u8,
            Self::Scope => 4_u8,
            Self::ApplyMode => 5_u8,
            Self::Exposure => 6_u8,
            Self::Surface => 7_u8,
            Self::NetworkProfile => 8_u8,
            Self::InstrumentationLevel => 9_u8,
            Self::TraceExportTarget => 10_u8,
            Self::LogLevel => 11_u8,
            Self::ConsentItem => 12_u8,
            Self::ConsentTraceOperation => 13_u8,
            Self::ForbiddenSetting => 14_u8,
            Self::ProtocolFixedField => 15_u8,
            Self::DocumentVersion => 16_u8,
            Self::BandwidthLimitMode => 17_u8,
            Self::IdleCpuLimitMode => 18_u8,
            Self::BoundField => 19_u8,
            Self::ValueDomain => 20_u8,
            Self::ShippedDefault => 21_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsDeclarationDomain`].
    pub fn try_from_name(name: &str) -> SettingsDeclarationDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a nonzero boundary wire code into [`SettingsDeclarationDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsDeclarationDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for SettingsDeclarationDomain {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingsDeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsDeclarationDomain {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingsDeclarationDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingCategoryIdentifier {
    /// All `13` closed [`SettingCategoryIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 13] = [
        Self::Paths,
        Self::Storage,
        Self::Chain,
        Self::PackageHost,
        Self::Seeding,
        Self::Network,
        Self::Identity,
        Self::Publisher,
        Self::Privacy,
        Self::Updates,
        Self::Consent,
        Self::Diagnostics,
        Self::Advanced,
    ];

    /// Returns the canonical lowercase snake-case spelling for this category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Paths => "paths",
            Self::Storage => "storage",
            Self::Chain => "chain",
            Self::PackageHost => "package_host",
            Self::Seeding => "seeding",
            Self::Network => "network",
            Self::Identity => "identity",
            Self::Publisher => "publisher",
            Self::Privacy => "privacy",
            Self::Updates => "updates",
            Self::Consent => "consent",
            Self::Diagnostics => "diagnostics",
            Self::Advanced => "advanced",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=13_u8`) for this category.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Paths => 1_u8,
            Self::Storage => 2_u8,
            Self::Chain => 3_u8,
            Self::PackageHost => 4_u8,
            Self::Seeding => 5_u8,
            Self::Network => 6_u8,
            Self::Identity => 7_u8,
            Self::Publisher => 8_u8,
            Self::Privacy => 9_u8,
            Self::Updates => 10_u8,
            Self::Consent => 11_u8,
            Self::Diagnostics => 12_u8,
            Self::Advanced => 13_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingCategoryIdentifier`].
    pub fn try_from_name(name: &str) -> SettingCategoryIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::Category,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingCategoryIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingCategoryIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::Category,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SettingCategoryIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingCategoryIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingCategoryIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingCategoryIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingScopeIdentifier {
    /// All `3` closed [`SettingScopeIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Machine, Self::Identity, Self::Project];

    /// Returns the canonical lowercase snake-case spelling for this scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Identity => "identity",
            Self::Project => "project",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=3_u8`) for this scope.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Machine => 1_u8,
            Self::Identity => 2_u8,
            Self::Project => 3_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingScopeIdentifier`].
    pub fn try_from_name(name: &str) -> SettingScopeIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::Scope,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingScopeIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingScopeIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::Scope,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SettingScopeIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingScopeIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingScopeIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingScopeIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingApplyModeIdentifier {
    /// All `7` closed [`SettingApplyModeIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::Live,
        Self::NextJob,
        Self::MigrationJob,
        Self::MigrationJobWithRestart,
        Self::Restart,
        Self::InformationalOnly,
        Self::ReservedUnavailable,
    ];

    /// Returns the canonical lowercase snake-case spelling for this apply mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::NextJob => "next_job",
            Self::MigrationJob => "migration_job",
            Self::MigrationJobWithRestart => "migration_job_with_restart",
            Self::Restart => "restart",
            Self::InformationalOnly => "informational_only",
            Self::ReservedUnavailable => "reserved_unavailable",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=7_u8`) for this apply mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Live => 1_u8,
            Self::NextJob => 2_u8,
            Self::MigrationJob => 3_u8,
            Self::MigrationJobWithRestart => 4_u8,
            Self::Restart => 5_u8,
            Self::InformationalOnly => 6_u8,
            Self::ReservedUnavailable => 7_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingApplyModeIdentifier`].
    pub fn try_from_name(name: &str) -> SettingApplyModeIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::ApplyMode,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingApplyModeIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingApplyModeIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::ApplyMode,
            wire_code,
        )
    }

    /// Returns `true` when applying a setting change requires restarting the daemon.
    #[must_use]
    pub const fn requires_daemon_restart(self) -> bool {
        match self {
            Self::MigrationJobWithRestart | Self::Restart => true,
            Self::Live
            | Self::NextJob
            | Self::MigrationJob
            | Self::InformationalOnly
            | Self::ReservedUnavailable => false,
        }
    }

    /// Returns `true` when applying a setting change requires a reversible `ST-02` migration job.
    #[must_use]
    pub const fn requires_migration_job(self) -> bool {
        match self {
            Self::MigrationJob | Self::MigrationJobWithRestart => true,
            Self::Live
            | Self::NextJob
            | Self::Restart
            | Self::InformationalOnly
            | Self::ReservedUnavailable => false,
        }
    }

    /// Returns `true` when the setting is mutable in the catalogue.
    #[must_use]
    pub const fn is_mutable(self) -> bool {
        match self {
            Self::Live
            | Self::NextJob
            | Self::MigrationJob
            | Self::MigrationJobWithRestart
            | Self::Restart => true,
            Self::InformationalOnly | Self::ReservedUnavailable => false,
        }
    }
}

impl TryFrom<&str> for SettingApplyModeIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingApplyModeIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingApplyModeIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingApplyModeIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingExposureIdentifier {
    /// All `6` closed [`SettingExposureIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::InstallAndSettings,
        Self::DefaultSurface,
        Self::AdvancedSection,
        Self::RootDeviceOnly,
        Self::MechanismOnly,
        Self::ConsentTraceOnlyNotEditable,
    ];

    /// Returns the canonical lowercase snake-case spelling for this exposure tier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InstallAndSettings => "install_and_settings",
            Self::DefaultSurface => "default_surface",
            Self::AdvancedSection => "advanced_section",
            Self::RootDeviceOnly => "root_device_only",
            Self::MechanismOnly => "mechanism_only",
            Self::ConsentTraceOnlyNotEditable => "consent_trace_only_not_editable",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=6_u8`) for this exposure tier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InstallAndSettings => 1_u8,
            Self::DefaultSurface => 2_u8,
            Self::AdvancedSection => 3_u8,
            Self::RootDeviceOnly => 4_u8,
            Self::MechanismOnly => 5_u8,
            Self::ConsentTraceOnlyNotEditable => 6_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingExposureIdentifier`].
    pub fn try_from_name(name: &str) -> SettingExposureIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            SettingsDeclarationDomain::Exposure,
            name,
        )
    }

    /// Admits a nonzero boundary wire code into [`SettingExposureIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingExposureIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            SettingsDeclarationDomain::Exposure,
            wire_code,
        )
    }

    /// Returns `true` when this exposure tier is editable in MVP surfaces (`SI-19`).
    #[must_use]
    pub const fn is_editable_in_mvp(self) -> bool {
        match self {
            Self::InstallAndSettings
            | Self::DefaultSurface
            | Self::AdvancedSection
            | Self::RootDeviceOnly
            | Self::MechanismOnly => true,
            Self::ConsentTraceOnlyNotEditable => false,
        }
    }

    /// Returns `true` when this exposure tier is presented during onboarding/install (`ST-07`).
    #[must_use]
    pub const fn shown_at_install(self) -> bool {
        match self {
            Self::InstallAndSettings => true,
            Self::DefaultSurface
            | Self::AdvancedSection
            | Self::RootDeviceOnly
            | Self::MechanismOnly
            | Self::ConsentTraceOnlyNotEditable => false,
        }
    }
}

impl TryFrom<&str> for SettingExposureIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: &str) -> SettingExposureIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingExposureIdentifier {
    type Error = SettingsDeclarationError;

    fn try_from(value: u8) -> SettingExposureIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
