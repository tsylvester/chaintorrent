//! Closed-set identifier implementations and [`MacosFirewallSettingsError`] `Display`/`Error` implementations for [`super`].

use std::error::Error as StdError;
use std::fmt;

use firewall_port::declaration::FirewallPrivilegeScope;

use super::interface::{
    MacosFirewallBackendMode, MacosFirewallBackendModeAdmissionReturn, MacosFirewallSettingsDomain,
    MacosFirewallSettingsDomainAdmissionReturn, MacosFirewallSettingsError,
    MacosFirewallSettingsField, MacosFirewallSettingsFieldAdmissionReturn,
};

impl MacosFirewallSettingsDomain {
    /// Complete list of all [`MacosFirewallSettingsDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: &'static [Self] = &[Self::Domain, Self::SettingsField, Self::BackendMode];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SettingsField => "settings_field",
            Self::BackendMode => "backend_mode",
        }
    }

    /// Returns the distinct non-zero wire code of this domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SettingsField => 2_u8,
            Self::BackendMode => 3_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`MacosFirewallSettingsDomain`].
    pub fn try_from_name(name: &str) -> MacosFirewallSettingsDomainAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(MacosFirewallSettingsError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a canonical wire code into [`MacosFirewallSettingsDomain`].
    pub fn try_from_wire_code(code: u8) -> MacosFirewallSettingsDomainAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(MacosFirewallSettingsError::UnknownWireCode {
            domain: Self::Domain,
            unrecognized_code: code,
        })
    }
}

impl TryFrom<&str> for MacosFirewallSettingsDomain {
    type Error = MacosFirewallSettingsError;

    fn try_from(value: &str) -> MacosFirewallSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosFirewallSettingsDomain {
    type Error = MacosFirewallSettingsError;

    fn try_from(value: u8) -> MacosFirewallSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl MacosFirewallSettingsField {
    /// Complete list of all [`MacosFirewallSettingsField`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: &'static [Self] = &[
        Self::SchemaVersion,
        Self::PfAnchorName,
        Self::RuleLabelPrefix,
        Self::BackendMode,
        Self::AdmittedPortRangeStart,
        Self::AdmittedPortRangeEnd,
        Self::MaxExplicitPortSpan,
        Self::DefaultPortSelectionMode,
        Self::DefaultInterfaceScope,
        Self::DefaultPortMappingPolicy,
        Self::DefaultConsentPolicy,
        Self::DefaultPrivilegeScope,
        Self::CallDeadlineMillis,
        Self::MaxRetryAttempts,
        Self::RetryBackoffMillis,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling of this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::PfAnchorName => "pf_anchor_name",
            Self::RuleLabelPrefix => "rule_label_prefix",
            Self::BackendMode => "backend_mode",
            Self::AdmittedPortRangeStart => "admitted_port_range_start",
            Self::AdmittedPortRangeEnd => "admitted_port_range_end",
            Self::MaxExplicitPortSpan => "max_explicit_port_span",
            Self::DefaultPortSelectionMode => "default_port_selection_mode",
            Self::DefaultInterfaceScope => "default_interface_scope",
            Self::DefaultPortMappingPolicy => "default_port_mapping_policy",
            Self::DefaultConsentPolicy => "default_consent_policy",
            Self::DefaultPrivilegeScope => "default_privilege_scope",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
            Self::RetryBackoffMillis => "retry_backoff_millis",
        }
    }

    /// Returns the distinct non-zero wire code of this field.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::PfAnchorName => 2_u8,
            Self::RuleLabelPrefix => 3_u8,
            Self::BackendMode => 4_u8,
            Self::AdmittedPortRangeStart => 5_u8,
            Self::AdmittedPortRangeEnd => 6_u8,
            Self::MaxExplicitPortSpan => 7_u8,
            Self::DefaultPortSelectionMode => 8_u8,
            Self::DefaultInterfaceScope => 9_u8,
            Self::DefaultPortMappingPolicy => 10_u8,
            Self::DefaultConsentPolicy => 11_u8,
            Self::DefaultPrivilegeScope => 12_u8,
            Self::CallDeadlineMillis => 13_u8,
            Self::MaxRetryAttempts => 14_u8,
            Self::RetryBackoffMillis => 15_u8,
        }
    }

    /// Admits a canonical lowercase snake-case JSON key into [`MacosFirewallSettingsField`].
    pub fn try_from_name(name: &str) -> MacosFirewallSettingsFieldAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(MacosFirewallSettingsError::UnknownIdentifierName {
            domain: MacosFirewallSettingsDomain::SettingsField,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a canonical wire code into [`MacosFirewallSettingsField`].
    pub fn try_from_wire_code(code: u8) -> MacosFirewallSettingsFieldAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(MacosFirewallSettingsError::UnknownWireCode {
            domain: MacosFirewallSettingsDomain::SettingsField,
            unrecognized_code: code,
        })
    }
}

impl TryFrom<&str> for MacosFirewallSettingsField {
    type Error = MacosFirewallSettingsError;

    fn try_from(value: &str) -> MacosFirewallSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosFirewallSettingsField {
    type Error = MacosFirewallSettingsError;

    fn try_from(value: u8) -> MacosFirewallSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl MacosFirewallBackendMode {
    /// Complete list of all [`MacosFirewallBackendMode`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: &'static [Self] = &[
        Self::ApplicationFirewallOnly,
        Self::PfAnchorWithAppFallback,
        Self::PfAnchorOnly,
    ];

    /// Returns the canonical lowercase snake-case spelling of this backend mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ApplicationFirewallOnly => "application_firewall_only",
            Self::PfAnchorWithAppFallback => "pf_anchor_with_app_fallback",
            Self::PfAnchorOnly => "pf_anchor_only",
        }
    }

    /// Returns the distinct non-zero wire code of this backend mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ApplicationFirewallOnly => 1_u8,
            Self::PfAnchorWithAppFallback => 2_u8,
            Self::PfAnchorOnly => 3_u8,
        }
    }

    /// Reports whether `scope` is supported by this macOS firewall backend posture.
    #[must_use]
    pub const fn admits_privilege_scope(self, scope: FirewallPrivilegeScope) -> bool {
        match (self, scope) {
            (
                Self::ApplicationFirewallOnly,
                FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
            ) => true,
            (Self::ApplicationFirewallOnly, FirewallPrivilegeScope::ElevatedSystemRule) => false,
            (
                Self::PfAnchorWithAppFallback,
                FirewallPrivilegeScope::UnprivilegedApplicationPrompt
                | FirewallPrivilegeScope::ElevatedSystemRule,
            ) => true,
            (Self::PfAnchorOnly, FirewallPrivilegeScope::ElevatedSystemRule) => true,
            (Self::PfAnchorOnly, FirewallPrivilegeScope::UnprivilegedApplicationPrompt) => false,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`MacosFirewallBackendMode`].
    pub fn try_from_name(name: &str) -> MacosFirewallBackendModeAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(MacosFirewallSettingsError::UnknownIdentifierName {
            domain: MacosFirewallSettingsDomain::BackendMode,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a canonical wire code into [`MacosFirewallBackendMode`].
    pub fn try_from_wire_code(code: u8) -> MacosFirewallBackendModeAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(MacosFirewallSettingsError::UnknownWireCode {
            domain: MacosFirewallSettingsDomain::BackendMode,
            unrecognized_code: code,
        })
    }
}

impl TryFrom<&str> for MacosFirewallBackendMode {
    type Error = MacosFirewallSettingsError;

    fn try_from(value: &str) -> MacosFirewallBackendModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosFirewallBackendMode {
    type Error = MacosFirewallSettingsError;

    fn try_from(value: u8) -> MacosFirewallBackendModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for MacosFirewallSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FirewallDeclaration(inner) => {
                write!(f, "macos firewall settings declaration error: {inner}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name: _,
            } => write!(
                f,
                "unrecognized identifier name in macos firewall settings domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode {
                domain,
                unrecognized_code,
            } => write!(
                f,
                "unrecognized wire code {unrecognized_code} in macos firewall settings domain '{}'",
                domain.name()
            ),
            Self::NonObjectDocument => {
                f.write_str("macos firewall settings JSON document must be an object")
            }
            Self::DocumentExceedsSizeCeiling {
                observed_bytes,
                max_bytes,
            } => write!(
                f,
                "macos firewall settings document size {observed_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::DocumentExceedsDepthCeiling {
                observed_depth,
                max_depth,
            } => write!(
                f,
                "macos firewall settings document nesting depth {observed_depth} exceeds maximum {max_depth}"
            ),
            Self::DocumentExceedsKeyCeiling {
                observed_keys,
                max_keys,
            } => write!(
                f,
                "macos firewall settings document key count {observed_keys} exceeds maximum {max_keys}"
            ),
            Self::UnknownSettingKey {
                unrecognized_key: _,
            } => f.write_str("macos firewall settings document contains an unrecognized key"),
            Self::MissingRequiredField { field } => write!(
                f,
                "macos firewall settings document is missing required field '{}'",
                field.name()
            ),
            Self::InvalidFieldType { field } => write!(
                f,
                "macos firewall settings field '{}' has an invalid JSON value type",
                field.name()
            ),
            Self::UnsupportedSchemaVersion {
                found_version,
                supported_version,
            } => write!(
                f,
                "unsupported macos firewall settings schema version {found_version}; expected {supported_version}"
            ),
            Self::PfAnchorNameExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "macos pf anchor name length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::RuleLabelPrefixExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "macos firewall rule-label prefix length {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::PrivilegedPortEnvelopeRefused {
                start_port,
                min_unprivileged_port,
            } => write!(
                f,
                "macos firewall port envelope starting at {start_port} is below minimum unprivileged port {min_unprivileged_port}"
            ),
            Self::ExplicitPortSpanOutOfBounds {
                span,
                min_span,
                max_allowed_span,
            } => write!(
                f,
                "macos firewall explicit port span {span} lies outside {min_span}..={max_allowed_span}"
            ),
            Self::IncompatibleBackendAndPrivilegeScope {
                backend_mode,
                privilege_scope,
            } => write!(
                f,
                "macos firewall backend mode '{}' is incompatible with privilege scope '{}'",
                backend_mode.name(),
                privilege_scope.name()
            ),
            Self::CallDeadlineOutOfBounds {
                deadline_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "macos firewall call deadline {deadline_millis} ms lies outside {min_millis}..={max_millis} ms"
            ),
            Self::RetryAttemptsExceedMaximum {
                attempts,
                max_attempts,
            } => write!(
                f,
                "macos firewall retry attempts {attempts} exceed maximum {max_attempts}"
            ),
            Self::RetryBackoffOutOfBounds {
                backoff_millis,
                min_millis,
                max_allowed_millis,
            } => write!(
                f,
                "macos firewall retry backoff {backoff_millis} ms lies outside {min_millis}..={max_allowed_millis} ms"
            ),
        }
    }
}

impl StdError for MacosFirewallSettingsError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::FirewallDeclaration(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::NonObjectDocument
            | Self::DocumentExceedsSizeCeiling { .. }
            | Self::DocumentExceedsDepthCeiling { .. }
            | Self::DocumentExceedsKeyCeiling { .. }
            | Self::UnknownSettingKey { .. }
            | Self::MissingRequiredField { .. }
            | Self::InvalidFieldType { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::PfAnchorNameExceedsMaximum { .. }
            | Self::RuleLabelPrefixExceedsMaximum { .. }
            | Self::PrivilegedPortEnvelopeRefused { .. }
            | Self::ExplicitPortSpanOutOfBounds { .. }
            | Self::IncompatibleBackendAndPrivilegeScope { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::RetryAttemptsExceedMaximum { .. }
            | Self::RetryBackoffOutOfBounds { .. } => None,
        }
    }
}
