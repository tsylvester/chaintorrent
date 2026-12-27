//! Closed-set identifier methods, `TryFrom` delegations, and secret-free `Display`/`Error` implementations for [`super`].

use std::fmt;

use super::interface::{
    NpmPackageHostSettingsDomain, NpmPackageHostSettingsDomainAdmissionReturn,
    NpmPackageHostSettingsError, NpmPackageHostSettingsField,
    NpmPackageHostSettingsFieldAdmissionReturn, NpmPackageHostSettingsSchemaVersion,
    NpmPackageHostSettingsSchemaVersionAdmissionReturn,
};

impl NpmPackageHostSettingsDomain {
    /// All closed domain variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::SchemaVersion, Self::Field];

    /// Returns the canonical lowercase snake-case boundary spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::Field => "field",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::Field => 3_u8,
        }
    }

    /// Admits a boundary text spelling into [`Self`] or fails closed with [`NpmPackageHostSettingsError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> NpmPackageHostSettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(NpmPackageHostSettingsError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary nonzero `u8` wire code into [`Self`] or fails closed with [`NpmPackageHostSettingsError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> NpmPackageHostSettingsDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(NpmPackageHostSettingsError::UnknownWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl TryFrom<&str> for NpmPackageHostSettingsDomain {
    type Error = NpmPackageHostSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for NpmPackageHostSettingsDomain {
    type Error = NpmPackageHostSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl NpmPackageHostSettingsSchemaVersion {
    /// All closed schema version variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase snake-case boundary spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a boundary text spelling into [`Self`] or fails closed with [`NpmPackageHostSettingsError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> NpmPackageHostSettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(NpmPackageHostSettingsError::UnknownIdentifierName {
            domain: NpmPackageHostSettingsDomain::SchemaVersion,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary nonzero `u8` wire code into [`Self`] or fails closed with [`NpmPackageHostSettingsError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> NpmPackageHostSettingsSchemaVersionAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(NpmPackageHostSettingsError::UnknownWireCode {
            domain: NpmPackageHostSettingsDomain::SchemaVersion,
            wire_code,
        })
    }
}

impl TryFrom<&str> for NpmPackageHostSettingsSchemaVersion {
    type Error = NpmPackageHostSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for NpmPackageHostSettingsSchemaVersion {
    type Error = NpmPackageHostSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl NpmPackageHostSettingsField {
    /// All closed settings field variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::SchemaVersion,
        Self::LoopbackBindPort,
        Self::PreParseRequestCeilingBytes,
        Self::CanonicalRegistryHost,
        Self::AliasEvidencePolicy,
        Self::CallDeadlineMillis,
        Self::MaxConcurrentLoopbackRequests,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::LoopbackBindPort => "loopback_bind_port",
            Self::PreParseRequestCeilingBytes => "pre_parse_request_ceiling_bytes",
            Self::CanonicalRegistryHost => "canonical_registry_host",
            Self::AliasEvidencePolicy => "alias_evidence_policy",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxConcurrentLoopbackRequests => "max_concurrent_loopback_requests",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::LoopbackBindPort => 2_u8,
            Self::PreParseRequestCeilingBytes => 3_u8,
            Self::CanonicalRegistryHost => 4_u8,
            Self::AliasEvidencePolicy => 5_u8,
            Self::CallDeadlineMillis => 6_u8,
            Self::MaxConcurrentLoopbackRequests => 7_u8,
        }
    }

    /// Admits a boundary JSON key spelling into [`Self`] or fails closed with [`NpmPackageHostSettingsError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> NpmPackageHostSettingsFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(NpmPackageHostSettingsError::UnknownIdentifierName {
            domain: NpmPackageHostSettingsDomain::Field,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a boundary nonzero `u8` wire code into [`Self`] or fails closed with [`NpmPackageHostSettingsError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> NpmPackageHostSettingsFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(NpmPackageHostSettingsError::UnknownWireCode {
            domain: NpmPackageHostSettingsDomain::Field,
            wire_code,
        })
    }
}

impl TryFrom<&str> for NpmPackageHostSettingsField {
    type Error = NpmPackageHostSettingsError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for NpmPackageHostSettingsField {
    type Error = NpmPackageHostSettingsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for NpmPackageHostSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PackageHostDeclaration(inner) => {
                write!(f, "package-host declaration refusal: {inner}")
            }
            Self::DocumentExceedsMaximumBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "npm package-host settings document byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DocumentExceedsMaximumDepth { max_depth } => write!(
                f,
                "npm package-host settings document nesting depth exceeds maximum {max_depth}"
            ),
            Self::DocumentNotJsonObject => {
                write!(
                    f,
                    "npm package-host settings document must be a JSON object"
                )
            }
            Self::UnknownSettingsField { field_name } => {
                write!(
                    f,
                    "unrecognized npm package-host settings field: {field_name}"
                )
            }
            Self::InvalidFieldType { field } => write!(
                f,
                "invalid JSON scalar type for npm package-host settings field {}",
                field.name()
            ),
            Self::IntegerOverflow { field } => write!(
                f,
                "integer overflow for npm package-host settings field {}",
                field.name()
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier name: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code: {wire_code}", domain.name())
            }
            Self::LoopbackBindPortOutOfBounds {
                attempted_port,
                min_port,
                max_port,
            } => write!(
                f,
                "loopback bind port {attempted_port} lies outside {min_port}..={max_port}"
            ),
            Self::CallDeadlineOutOfBounds {
                attempted_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "call deadline {attempted_millis} ms lies outside {min_millis}..={max_millis} ms"
            ),
            Self::MaxConcurrentRequestsOutOfBounds {
                attempted_requests,
                min_requests,
                max_requests,
            } => write!(
                f,
                "max concurrent loopback requests {attempted_requests} lies outside {min_requests}..={max_requests}"
            ),
        }
    }
}

impl std::error::Error for NpmPackageHostSettingsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PackageHostDeclaration(inner) => Some(inner),
            Self::DocumentExceedsMaximumBytes { .. }
            | Self::DocumentExceedsMaximumDepth { .. }
            | Self::DocumentNotJsonObject
            | Self::UnknownSettingsField { .. }
            | Self::InvalidFieldType { .. }
            | Self::IntegerOverflow { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::LoopbackBindPortOutOfBounds { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::MaxConcurrentRequestsOutOfBounds { .. } => None,
        }
    }
}
