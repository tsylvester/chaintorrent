//! Closed-set `ALL`, `name`, `wire_code`, and boundary admission implementations for [`super`].

use super::interface::{
    ExpectedJsonValueKind, ExpectedJsonValueKindAdmissionReturn, ResolutionSettingsDomain,
    ResolutionSettingsDomainAdmissionReturn, ResolutionSettingsError, ResolutionSettingsField,
    ResolutionSettingsFieldAdmissionReturn,
};

impl ResolutionSettingsDomain {
    /// All [`ResolutionSettingsDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::Field, Self::JsonValueKind];

    /// Returns the canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Field => "field",
            Self::JsonValueKind => "json_value_kind",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Field => 2_u8,
            Self::JsonValueKind => 3_u8,
        }
    }

    /// Admits a boundary spelling into [`ResolutionSettingsDomain`], failing closed on unknown text.
    pub fn try_from_name(name: &str) -> ResolutionSettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(ResolutionSettingsError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`ResolutionSettingsDomain`], failing closed on `0_u8` or unrecognized codes.
    pub const fn try_from_wire_code(wire_code: u8) -> ResolutionSettingsDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::Field),
            3_u8 => Ok(Self::JsonValueKind),
            _ => Err(ResolutionSettingsError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ResolutionSettingsDomain {
    type Error = ResolutionSettingsError;

    fn try_from(value: &str) -> ResolutionSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ResolutionSettingsDomain {
    type Error = ResolutionSettingsError;

    fn try_from(value: u8) -> ResolutionSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ResolutionSettingsField {
    /// All [`ResolutionSettingsField`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 15] = [
        Self::SchemaVersion,
        Self::OperatingMode,
        Self::AutomaticGrantRequestsConsented,
        Self::CiphertextPrefetchConsented,
        Self::FirstRunDoublingDisclosed,
        Self::HedgeDelayMillis,
        Self::BoundedGrantWaitMillis,
        Self::HealthProbeDeadlineMillis,
        Self::RequiredHealthProbeComponents,
        Self::GrantRequestBatchSize,
        Self::Caip2Namespace,
        Self::PrefetchConcurrency,
        Self::DeferPrefetchOnMeteredNetwork,
        Self::DeferPrefetchOnBatteryPower,
        Self::OutagePackumentMaxVersions,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::OperatingMode => "operating_mode",
            Self::AutomaticGrantRequestsConsented => "automatic_grant_requests_consented",
            Self::CiphertextPrefetchConsented => "ciphertext_prefetch_consented",
            Self::FirstRunDoublingDisclosed => "first_run_doubling_disclosed",
            Self::HedgeDelayMillis => "hedge_delay_millis",
            Self::BoundedGrantWaitMillis => "bounded_grant_wait_millis",
            Self::HealthProbeDeadlineMillis => "health_probe_deadline_millis",
            Self::RequiredHealthProbeComponents => "required_health_probe_components",
            Self::GrantRequestBatchSize => "grant_request_batch_size",
            Self::Caip2Namespace => "caip2_namespace",
            Self::PrefetchConcurrency => "prefetch_concurrency",
            Self::DeferPrefetchOnMeteredNetwork => "defer_prefetch_on_metered_network",
            Self::DeferPrefetchOnBatteryPower => "defer_prefetch_on_battery_power",
            Self::OutagePackumentMaxVersions => "outage_packument_max_versions",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::OperatingMode => 2_u8,
            Self::AutomaticGrantRequestsConsented => 3_u8,
            Self::CiphertextPrefetchConsented => 4_u8,
            Self::FirstRunDoublingDisclosed => 5_u8,
            Self::HedgeDelayMillis => 6_u8,
            Self::BoundedGrantWaitMillis => 7_u8,
            Self::HealthProbeDeadlineMillis => 8_u8,
            Self::RequiredHealthProbeComponents => 9_u8,
            Self::GrantRequestBatchSize => 10_u8,
            Self::Caip2Namespace => 11_u8,
            Self::PrefetchConcurrency => 12_u8,
            Self::DeferPrefetchOnMeteredNetwork => 13_u8,
            Self::DeferPrefetchOnBatteryPower => 14_u8,
            Self::OutagePackumentMaxVersions => 15_u8,
        }
    }

    /// Admits a boundary JSON key spelling into [`ResolutionSettingsField`], failing closed on unknown keys.
    pub fn try_from_name(name: &str) -> ResolutionSettingsFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(ResolutionSettingsError::UnknownIdentifierName {
            domain: ResolutionSettingsDomain::Field,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`ResolutionSettingsField`], failing closed on `0_u8` or unrecognized codes.
    pub const fn try_from_wire_code(wire_code: u8) -> ResolutionSettingsFieldAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SchemaVersion),
            2_u8 => Ok(Self::OperatingMode),
            3_u8 => Ok(Self::AutomaticGrantRequestsConsented),
            4_u8 => Ok(Self::CiphertextPrefetchConsented),
            5_u8 => Ok(Self::FirstRunDoublingDisclosed),
            6_u8 => Ok(Self::HedgeDelayMillis),
            7_u8 => Ok(Self::BoundedGrantWaitMillis),
            8_u8 => Ok(Self::HealthProbeDeadlineMillis),
            9_u8 => Ok(Self::RequiredHealthProbeComponents),
            10_u8 => Ok(Self::GrantRequestBatchSize),
            11_u8 => Ok(Self::Caip2Namespace),
            12_u8 => Ok(Self::PrefetchConcurrency),
            13_u8 => Ok(Self::DeferPrefetchOnMeteredNetwork),
            14_u8 => Ok(Self::DeferPrefetchOnBatteryPower),
            15_u8 => Ok(Self::OutagePackumentMaxVersions),
            _ => Err(ResolutionSettingsError::UnknownWireCode {
                domain: ResolutionSettingsDomain::Field,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ResolutionSettingsField {
    type Error = ResolutionSettingsError;

    fn try_from(value: &str) -> ResolutionSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ResolutionSettingsField {
    type Error = ResolutionSettingsError;

    fn try_from(value: u8) -> ResolutionSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ExpectedJsonValueKind {
    /// All [`ExpectedJsonValueKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Object,
        Self::UnsignedInteger,
        Self::Boolean,
        Self::Text,
        Self::StringArray,
    ];

    /// Returns the canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Object => "object",
            Self::UnsignedInteger => "unsigned_integer",
            Self::Boolean => "boolean",
            Self::Text => "text",
            Self::StringArray => "string_array",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Object => 1_u8,
            Self::UnsignedInteger => 2_u8,
            Self::Boolean => 3_u8,
            Self::Text => 4_u8,
            Self::StringArray => 5_u8,
        }
    }

    /// Admits a boundary spelling into [`ExpectedJsonValueKind`], failing closed on unknown text.
    pub fn try_from_name(name: &str) -> ExpectedJsonValueKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(ResolutionSettingsError::UnknownIdentifierName {
            domain: ResolutionSettingsDomain::JsonValueKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`ExpectedJsonValueKind`], failing closed on `0_u8` or unrecognized codes.
    pub const fn try_from_wire_code(wire_code: u8) -> ExpectedJsonValueKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Object),
            2_u8 => Ok(Self::UnsignedInteger),
            3_u8 => Ok(Self::Boolean),
            4_u8 => Ok(Self::Text),
            5_u8 => Ok(Self::StringArray),
            _ => Err(ResolutionSettingsError::UnknownWireCode {
                domain: ResolutionSettingsDomain::JsonValueKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for ExpectedJsonValueKind {
    type Error = ResolutionSettingsError;

    fn try_from(value: &str) -> ExpectedJsonValueKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ExpectedJsonValueKind {
    type Error = ResolutionSettingsError;

    fn try_from(value: u8) -> ExpectedJsonValueKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
