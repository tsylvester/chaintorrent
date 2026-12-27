//! Closed-set identifier implementations and secret-free `Display` / `Error` implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{
    WindowsFirewallProfileScope, WindowsFirewallProfileScopeAdmissionReturn,
    WindowsFirewallSettingsDomain, WindowsFirewallSettingsDomainAdmissionReturn,
    WindowsFirewallSettingsError, WindowsFirewallSettingsField,
    WindowsFirewallSettingsFieldAdmissionReturn,
};

impl WindowsFirewallProfileScope {
    /// Complete closed set of [`WindowsFirewallProfileScope`] variants in strictly ascending `wire_code` and `Ord` order.
    pub const ALL: &'static [Self] =
        &[Self::PrivateOnly, Self::PrivateAndDomain, Self::AllProfiles];

    /// Total canonical wire code for this Windows Defender Firewall profile scope.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PrivateOnly => 1_u8,
            Self::PrivateAndDomain => 2_u8,
            Self::AllProfiles => 3_u8,
        }
    }

    /// Total canonical lowercase snake-case spelling for this Windows Defender Firewall profile scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrivateOnly => "private_only",
            Self::PrivateAndDomain => "private_and_domain",
            Self::AllProfiles => "all_profiles",
        }
    }

    /// Admits a wire code into [`WindowsFirewallProfileScope`], failing closed on unrecognized codes.
    pub fn try_from_wire_code(code: u8) -> WindowsFirewallProfileScopeAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(WindowsFirewallSettingsError::UnknownWireCode {
            domain: WindowsFirewallSettingsDomain::ProfileScope,
            unrecognized_code: code,
        })
    }

    /// Admits a canonical spelling into [`WindowsFirewallProfileScope`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> WindowsFirewallProfileScopeAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(WindowsFirewallSettingsError::UnknownName {
            domain: WindowsFirewallSettingsDomain::ProfileScope,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<u8> for WindowsFirewallProfileScope {
    type Error = WindowsFirewallSettingsError;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(code)
    }
}

impl TryFrom<&str> for WindowsFirewallProfileScope {
    type Error = WindowsFirewallSettingsError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(name)
    }
}

impl WindowsFirewallSettingsField {
    /// Complete closed set of [`WindowsFirewallSettingsField`] variants in strictly ascending `wire_code` and `Ord` order.
    pub const ALL: &'static [Self] = &[
        Self::SchemaVersion,
        Self::RuleLabelPrefix,
        Self::PortEnvelopeStart,
        Self::PortEnvelopeEnd,
        Self::MaxExplicitRangePorts,
        Self::ConsentPolicy,
        Self::PrivilegeScope,
        Self::DefaultProtocol,
        Self::DefaultPortSelectionMode,
        Self::DefaultInterfaceScope,
        Self::DefaultPortMappingPolicy,
        Self::ProfileScope,
        Self::CallDeadlineMillis,
    ];

    /// Total canonical wire code for this JSON settings field identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::RuleLabelPrefix => 2_u8,
            Self::PortEnvelopeStart => 3_u8,
            Self::PortEnvelopeEnd => 4_u8,
            Self::MaxExplicitRangePorts => 5_u8,
            Self::ConsentPolicy => 6_u8,
            Self::PrivilegeScope => 7_u8,
            Self::DefaultProtocol => 8_u8,
            Self::DefaultPortSelectionMode => 9_u8,
            Self::DefaultInterfaceScope => 10_u8,
            Self::DefaultPortMappingPolicy => 11_u8,
            Self::ProfileScope => 12_u8,
            Self::CallDeadlineMillis => 13_u8,
        }
    }

    /// Total canonical lowercase snake-case JSON key spelling for this field identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::RuleLabelPrefix => "rule_label_prefix",
            Self::PortEnvelopeStart => "port_envelope_start",
            Self::PortEnvelopeEnd => "port_envelope_end",
            Self::MaxExplicitRangePorts => "max_explicit_range_ports",
            Self::ConsentPolicy => "consent_policy",
            Self::PrivilegeScope => "privilege_scope",
            Self::DefaultProtocol => "default_protocol",
            Self::DefaultPortSelectionMode => "default_port_selection_mode",
            Self::DefaultInterfaceScope => "default_interface_scope",
            Self::DefaultPortMappingPolicy => "default_port_mapping_policy",
            Self::ProfileScope => "profile_scope",
            Self::CallDeadlineMillis => "call_deadline_millis",
        }
    }

    /// Admits a wire code into [`WindowsFirewallSettingsField`], failing closed on unrecognized codes.
    pub fn try_from_wire_code(code: u8) -> WindowsFirewallSettingsFieldAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(WindowsFirewallSettingsError::UnknownWireCode {
            domain: WindowsFirewallSettingsDomain::SettingsField,
            unrecognized_code: code,
        })
    }

    /// Admits a canonical JSON key spelling into [`WindowsFirewallSettingsField`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> WindowsFirewallSettingsFieldAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(WindowsFirewallSettingsError::UnknownName {
            domain: WindowsFirewallSettingsDomain::SettingsField,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<u8> for WindowsFirewallSettingsField {
    type Error = WindowsFirewallSettingsError;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(code)
    }
}

impl TryFrom<&str> for WindowsFirewallSettingsField {
    type Error = WindowsFirewallSettingsError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(name)
    }
}

impl WindowsFirewallSettingsDomain {
    /// Complete closed set of [`WindowsFirewallSettingsDomain`] variants in strictly ascending `wire_code` and `Ord` order.
    pub const ALL: &'static [Self] = &[Self::ProfileScope, Self::SettingsField, Self::Domain];

    /// Total canonical wire code for this local closed-set domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProfileScope => 1_u8,
            Self::SettingsField => 2_u8,
            Self::Domain => 3_u8,
        }
    }

    /// Total canonical lowercase snake-case spelling for this local closed-set domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProfileScope => "profile_scope",
            Self::SettingsField => "settings_field",
            Self::Domain => "domain",
        }
    }

    /// Admits a wire code into [`WindowsFirewallSettingsDomain`], failing closed on unrecognized codes.
    pub fn try_from_wire_code(code: u8) -> WindowsFirewallSettingsDomainAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(WindowsFirewallSettingsError::UnknownWireCode {
            domain: Self::Domain,
            unrecognized_code: code,
        })
    }

    /// Admits a canonical spelling into [`WindowsFirewallSettingsDomain`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> WindowsFirewallSettingsDomainAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(WindowsFirewallSettingsError::UnknownName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<u8> for WindowsFirewallSettingsDomain {
    type Error = WindowsFirewallSettingsError;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(code)
    }
}

impl TryFrom<&str> for WindowsFirewallSettingsDomain {
    type Error = WindowsFirewallSettingsError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(name)
    }
}

impl fmt::Display for WindowsFirewallSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FirewallDeclaration(inner) => {
                write!(f, "windows firewall settings declaration refusal: {inner}")
            }
            Self::DocumentDepthExceedsMaximum {
                actual_depth,
                max_depth,
            } => write!(
                f,
                "windows firewall settings JSON depth {actual_depth} exceeds maximum {max_depth}"
            ),
            Self::DocumentSizeExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "windows firewall settings JSON size {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::DocumentNotJsonObject => {
                write!(f, "windows firewall settings JSON root must be an object")
            }
            Self::UnknownSettingsField { field_name } => {
                write!(
                    f,
                    "unrecognized windows firewall settings field `{field_name}`"
                )
            }
            Self::MissingSchemaVersion => {
                write!(
                    f,
                    "windows firewall settings missing required `schema_version`"
                )
            }
            Self::UnsupportedSchemaVersion {
                actual_version,
                expected_version,
            } => write!(
                f,
                "unsupported windows firewall settings schema_version {actual_version}; expected {expected_version}"
            ),
            Self::FieldTypeMismatch { field } => {
                write!(
                    f,
                    "windows firewall settings field `{}` has an unexpected JSON type",
                    field.name()
                )
            }
            Self::FieldIntegerOutOfRange { field } => {
                write!(
                    f,
                    "windows firewall settings integer field `{}` is out of range",
                    field.name()
                )
            }
            Self::UnknownName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized name `{unrecognized_name}` in windows firewall settings domain `{}`",
                domain.name()
            ),
            Self::UnknownWireCode {
                domain,
                unrecognized_code,
            } => write!(
                f,
                "unrecognized wire code {unrecognized_code} in windows firewall settings domain `{}`",
                domain.name()
            ),
            Self::RuleLabelPrefixExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "windows firewall rule_label_prefix length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::PrivilegedPortEnvelopeRequiresElevation {
                start_port,
                min_unprivileged_port,
            } => write!(
                f,
                "windows firewall port_envelope start_port {start_port} below {min_unprivileged_port} requires elevated privilege scope"
            ),
            Self::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports,
                max_allowed_span,
                envelope_port_count,
            } => write!(
                f,
                "windows firewall max_explicit_range_ports {max_explicit_range_ports} invalid for max span {max_allowed_span} and envelope port count {envelope_port_count}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "windows firewall call_deadline_millis {actual_millis} outside {min_millis}..={max_millis}"
            ),
        }
    }
}

impl Error for WindowsFirewallSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FirewallDeclaration(inner) => Some(inner),
            Self::DocumentDepthExceedsMaximum { .. }
            | Self::DocumentSizeExceedsMaximum { .. }
            | Self::DocumentNotJsonObject
            | Self::UnknownSettingsField { .. }
            | Self::MissingSchemaVersion
            | Self::UnsupportedSchemaVersion { .. }
            | Self::FieldTypeMismatch { .. }
            | Self::FieldIntegerOutOfRange { .. }
            | Self::UnknownName { .. }
            | Self::UnknownWireCode { .. }
            | Self::RuleLabelPrefixExceedsMaximum { .. }
            | Self::PrivilegedPortEnvelopeRequiresElevation { .. }
            | Self::InvalidMaxExplicitRangePorts { .. }
            | Self::CallDeadlineOutOfBounds { .. } => None,
        }
    }
}
