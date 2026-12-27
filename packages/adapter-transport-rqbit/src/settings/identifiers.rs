//! Closed identifier projections, boundary admissions, and secret-free
//! `RqbitTransportSettingsError` `Display` and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{
    ListenInterfaceScope, ListenInterfaceScopeAdmissionReturn, PeerEncryptionPolicy,
    PeerEncryptionPolicyAdmissionReturn, RqbitSettingField, RqbitSettingFieldAdmissionReturn,
    RqbitSettingsDomain, RqbitSettingsDomainAdmissionReturn, RqbitSettingsSchemaVersion,
    RqbitSettingsSchemaVersionAdmissionReturn, RqbitTransportSettingsError,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: RqbitSettingsDomain,
    name: &str,
) -> Result<T, RqbitTransportSettingsError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(RqbitTransportSettingsError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: RqbitSettingsDomain,
    wire_code: u8,
) -> Result<T, RqbitTransportSettingsError> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(RqbitTransportSettingsError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier_try_from {
    ($ty:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = RqbitTransportSettingsError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = RqbitTransportSettingsError;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl RqbitSettingsDomain {
    /// All closed [`RqbitSettingsDomain`] variants in declaration and strictly ascending wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::Domain,
        Self::SchemaVersion,
        Self::SettingField,
        Self::ListenInterfaceScope,
        Self::PeerEncryptionPolicy,
    ];

    /// Canonical lowercase snake-case spelling of this identifier domain.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::SchemaVersion => "schema_version",
            Self::SettingField => "setting_field",
            Self::ListenInterfaceScope => "listen_interface_scope",
            Self::PeerEncryptionPolicy => "peer_encryption_policy",
        }
    }

    /// Distinct nonzero `u8` wire code for this identifier domain (`0` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::SchemaVersion => 2_u8,
            Self::SettingField => 3_u8,
            Self::ListenInterfaceScope => 4_u8,
            Self::PeerEncryptionPolicy => 5_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitSettingsDomain`].
    pub fn try_from_name(name: &str) -> RqbitSettingsDomainAdmissionReturn {
        admit_by_name(Self::ALL, Self::name, RqbitSettingsDomain::Domain, name)
    }

    /// Admits a nonzero `u8` wire code into [`RqbitSettingsDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitSettingsDomainAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitSettingsDomain::Domain,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitSettingsDomain);

impl RqbitSettingsSchemaVersion {
    /// All closed [`RqbitSettingsSchemaVersion`] variants in strictly ascending wire-code order.
    pub const ALL: &'static [Self] = &[Self::V1];

    /// Canonical lowercase snake-case spelling of this schema version.
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire code for this schema version (`0` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitSettingsSchemaVersion`].
    pub fn try_from_name(name: &str) -> RqbitSettingsSchemaVersionAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitSettingsDomain::SchemaVersion,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`RqbitSettingsSchemaVersion`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitSettingsSchemaVersionAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitSettingsDomain::SchemaVersion,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitSettingsSchemaVersion);

impl RqbitSettingField {
    /// All closed [`RqbitSettingField`] variants in declaration and strictly ascending wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::SchemaVersion,
        Self::HolderScope,
        Self::AllowedOperations,
        Self::AllowedObjectKinds,
        Self::AllowedLocatorKinds,
        Self::AllowedPeerDialPolicies,
        Self::ListenInterface,
        Self::ListenPort,
        Self::EnableUpnpPortMapping,
        Self::MaxPeerConnectionsPerObject,
        Self::MaxTotalPeerConnections,
        Self::PeerEncryptionPolicy,
        Self::CallDeadlineMillis,
        Self::RetryInitialBackoffMillis,
        Self::RetryBackoffCeilingMillis,
        Self::MaxRetryAttempts,
    ];

    /// Canonical JSON object key spelling of this setting field.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::HolderScope => "holder_scope",
            Self::AllowedOperations => "allowed_operations",
            Self::AllowedObjectKinds => "allowed_object_kinds",
            Self::AllowedLocatorKinds => "allowed_locator_kinds",
            Self::AllowedPeerDialPolicies => "allowed_peer_dial_policies",
            Self::ListenInterface => "listen_interface",
            Self::ListenPort => "listen_port",
            Self::EnableUpnpPortMapping => "enable_upnp_port_mapping",
            Self::MaxPeerConnectionsPerObject => "max_peer_connections_per_object",
            Self::MaxTotalPeerConnections => "max_total_peer_connections",
            Self::PeerEncryptionPolicy => "peer_encryption_policy",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::RetryInitialBackoffMillis => "retry_initial_backoff_millis",
            Self::RetryBackoffCeilingMillis => "retry_backoff_ceiling_millis",
            Self::MaxRetryAttempts => "max_retry_attempts",
        }
    }

    /// Distinct nonzero `u8` wire code for this setting field (`0` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::HolderScope => 2_u8,
            Self::AllowedOperations => 3_u8,
            Self::AllowedObjectKinds => 4_u8,
            Self::AllowedLocatorKinds => 5_u8,
            Self::AllowedPeerDialPolicies => 6_u8,
            Self::ListenInterface => 7_u8,
            Self::ListenPort => 8_u8,
            Self::EnableUpnpPortMapping => 9_u8,
            Self::MaxPeerConnectionsPerObject => 10_u8,
            Self::MaxTotalPeerConnections => 11_u8,
            Self::PeerEncryptionPolicy => 12_u8,
            Self::CallDeadlineMillis => 13_u8,
            Self::RetryInitialBackoffMillis => 14_u8,
            Self::RetryBackoffCeilingMillis => 15_u8,
            Self::MaxRetryAttempts => 16_u8,
        }
    }

    /// Admits a canonical JSON key spelling into [`RqbitSettingField`].
    pub fn try_from_name(name: &str) -> RqbitSettingFieldAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitSettingsDomain::SettingField,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`RqbitSettingField`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitSettingFieldAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitSettingsDomain::SettingField,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitSettingField);

impl ListenInterfaceScope {
    /// All closed [`ListenInterfaceScope`] variants in declaration and strictly ascending wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::AllInterfaces,
        Self::LoopbackOnly,
        Self::UnspecifiedV4,
        Self::UnspecifiedV6,
    ];

    /// Canonical lowercase snake-case spelling of this listen-interface scope.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AllInterfaces => "all_interfaces",
            Self::LoopbackOnly => "loopback_only",
            Self::UnspecifiedV4 => "unspecified_v4",
            Self::UnspecifiedV6 => "unspecified_v6",
        }
    }

    /// Distinct nonzero `u8` wire code for this listen-interface scope (`0` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AllInterfaces => 1_u8,
            Self::LoopbackOnly => 2_u8,
            Self::UnspecifiedV4 => 3_u8,
            Self::UnspecifiedV6 => 4_u8,
        }
    }

    /// Admits a canonical spelling into [`ListenInterfaceScope`].
    pub fn try_from_name(name: &str) -> ListenInterfaceScopeAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitSettingsDomain::ListenInterfaceScope,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`ListenInterfaceScope`].
    pub fn try_from_wire_code(wire_code: u8) -> ListenInterfaceScopeAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitSettingsDomain::ListenInterfaceScope,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(ListenInterfaceScope);

impl PeerEncryptionPolicy {
    /// All closed [`PeerEncryptionPolicy`] variants in declaration and strictly ascending wire-code order.
    pub const ALL: &'static [Self] = &[Self::Required, Self::Preferred];

    /// Canonical lowercase snake-case spelling of this peer-encryption policy.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Preferred => "preferred",
        }
    }

    /// Distinct nonzero `u8` wire code for this peer-encryption policy (`0` reserved).
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Required => 1_u8,
            Self::Preferred => 2_u8,
        }
    }

    /// Admits a canonical spelling into [`PeerEncryptionPolicy`].
    pub fn try_from_name(name: &str) -> PeerEncryptionPolicyAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitSettingsDomain::PeerEncryptionPolicy,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`PeerEncryptionPolicy`].
    pub fn try_from_wire_code(wire_code: u8) -> PeerEncryptionPolicyAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitSettingsDomain::PeerEncryptionPolicy,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(PeerEncryptionPolicy);

impl fmt::Display for RqbitTransportSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RawJsonExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => {
                write!(
                    f,
                    "raw settings JSON length {actual_bytes} exceeds maximum {max_bytes}"
                )
            }
            Self::InvalidJsonSyntax { byte_offset } => {
                write!(
                    f,
                    "invalid settings JSON syntax near byte offset {byte_offset}"
                )
            }
            Self::JsonDepthExceedsMaximum { max_depth } => {
                write!(
                    f,
                    "settings JSON container depth exceeds maximum {max_depth}"
                )
            }
            Self::JsonNodeCountExceedsMaximum { max_nodes } => {
                write!(f, "settings JSON node count exceeds maximum {max_nodes}")
            }
            Self::JsonStringExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => {
                write!(
                    f,
                    "settings JSON string length {actual_bytes} exceeds maximum {max_bytes}"
                )
            }
            Self::JsonArrayExceedsMaximum {
                actual_len,
                max_len,
            } => {
                write!(
                    f,
                    "settings JSON array length {actual_len} exceeds maximum {max_len}"
                )
            }
            Self::ExpectedJsonObject { field: None } => {
                write!(f, "settings JSON document root must be an object")
            }
            Self::ExpectedJsonObject { field: Some(field) } => {
                write!(f, "settings field '{}' must be a JSON object", field.name())
            }
            Self::UnknownSettingKey {
                parent_field: None,
                key_byte_length,
            } => {
                write!(
                    f,
                    "unrecognized root settings key of {key_byte_length} bytes"
                )
            }
            Self::UnknownSettingKey {
                parent_field: Some(field),
                key_byte_length,
            } => write!(
                f,
                "unrecognized key of {key_byte_length} bytes under '{}'",
                field.name()
            ),
            Self::InvalidFieldType { field } => {
                write!(
                    f,
                    "invalid JSON value type for settings field '{}'",
                    field.name()
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier '{}' for settings domain '{}'",
                unrecognized_name,
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for settings domain '{}'",
                domain.name()
            ),
            Self::UnsupportedSchemaVersion { version } => {
                write!(
                    f,
                    "unsupported rqbit transport settings schema version '{version}'"
                )
            }
            Self::UnsupportedLocatorKindForRqbit { locator_kind } => write!(
                f,
                "locator kind '{}' is not supported by adapter-transport-rqbit",
                locator_kind.name()
            ),
            Self::DuplicateCapabilityEntry { field } => {
                write!(
                    f,
                    "duplicate capability entry in settings field '{}'",
                    field.name()
                )
            }
            Self::TransportDeclaration(inner) => {
                write!(f, "invalid transport holder scope declaration: {inner}")
            }
            Self::SwarmLocators(inner) => write!(f, "invalid swarm locator setting: {inner}"),
            Self::FixedListenPortOutOfRange {
                actual_port,
                min_port,
                max_port,
            } => {
                write!(
                    f,
                    "fixed listen port {actual_port} outside {min_port}..={max_port}"
                )
            }
            Self::UpnpForbiddenOnLoopbackInterface => {
                write!(
                    f,
                    "UPnP port mapping is forbidden on loopback_only listen interface"
                )
            }
            Self::PeerConnectionsPerObjectOutOfRange { actual, min, max } => {
                write!(
                    f,
                    "max_peer_connections_per_object {actual} outside {min}..={max}"
                )
            }
            Self::TotalPeerConnectionsOutOfRange { actual, min, max } => {
                write!(
                    f,
                    "max_total_peer_connections {actual} outside {min}..={max}"
                )
            }
            Self::TotalPeerConnectionsBelowPerObject { per_object, total } => write!(
                f,
                "max_total_peer_connections {total} is below max_peer_connections_per_object {per_object}"
            ),
            Self::CallDeadlineOutOfRange {
                actual_millis,
                min_millis,
                max_millis,
            } => {
                write!(
                    f,
                    "call_deadline_millis {actual_millis} outside {min_millis}..={max_millis}"
                )
            }
            Self::RetryInitialBackoffOutOfRange {
                actual_millis,
                min_millis,
                max_millis,
            } => {
                write!(
                    f,
                    "retry_initial_backoff_millis {actual_millis} outside {min_millis}..={max_millis}"
                )
            }
            Self::RetryBackoffCeilingOutOfRange {
                actual_millis,
                min_millis,
                max_millis,
            } => {
                write!(
                    f,
                    "retry_backoff_ceiling_millis {actual_millis} outside {min_millis}..={max_millis}"
                )
            }
            Self::RetryBackoffCeilingBelowInitial {
                initial_millis,
                ceiling_millis,
            } => write!(
                f,
                "retry_backoff_ceiling_millis {ceiling_millis} is below retry_initial_backoff_millis {initial_millis}"
            ),
            Self::RetryBackoffCeilingExceedsCallDeadline {
                ceiling_millis,
                deadline_millis,
            } => {
                write!(
                    f,
                    "retry_backoff_ceiling_millis {ceiling_millis} exceeds call_deadline_millis {deadline_millis}"
                )
            }
            Self::RetryAttemptsOutOfRange { actual, min, max } => {
                write!(f, "max_retry_attempts {actual} outside {min}..={max}")
            }
            Self::CheckedArithmeticOverflow => {
                write!(
                    f,
                    "checked integer arithmetic overflow during settings admission"
                )
            }
        }
    }
}

impl Error for RqbitTransportSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::TransportDeclaration(inner) => Some(inner),
            Self::SwarmLocators(inner) => Some(inner),
            Self::RawJsonExceedsMaximum { .. }
            | Self::InvalidJsonSyntax { .. }
            | Self::JsonDepthExceedsMaximum { .. }
            | Self::JsonNodeCountExceedsMaximum { .. }
            | Self::JsonStringExceedsMaximum { .. }
            | Self::JsonArrayExceedsMaximum { .. }
            | Self::ExpectedJsonObject { .. }
            | Self::UnknownSettingKey { .. }
            | Self::InvalidFieldType { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnsupportedSchemaVersion { .. }
            | Self::UnsupportedLocatorKindForRqbit { .. }
            | Self::DuplicateCapabilityEntry { .. }
            | Self::FixedListenPortOutOfRange { .. }
            | Self::UpnpForbiddenOnLoopbackInterface
            | Self::PeerConnectionsPerObjectOutOfRange { .. }
            | Self::TotalPeerConnectionsOutOfRange { .. }
            | Self::TotalPeerConnectionsBelowPerObject { .. }
            | Self::CallDeadlineOutOfRange { .. }
            | Self::RetryInitialBackoffOutOfRange { .. }
            | Self::RetryBackoffCeilingOutOfRange { .. }
            | Self::RetryBackoffCeilingBelowInitial { .. }
            | Self::RetryBackoffCeilingExceedsCallDeadline { .. }
            | Self::RetryAttemptsOutOfRange { .. }
            | Self::CheckedArithmeticOverflow => None,
        }
    }
}
