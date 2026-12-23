//! Closed-set `ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom<&str>`, and `TryFrom<u8>` implementations for the five settings enums in [`super`] (`XA-04`, `RO-05`).

use super::interface::{
    EscalationSinkTransportKind, EscalationSinkTransportKindAdmissionReturn,
    IpcOperatorEscalationSettingsDomain, IpcOperatorEscalationSettingsDomainAdmissionReturn,
    IpcOperatorEscalationSettingsError, IpcOperatorEscalationSettingsField,
    IpcOperatorEscalationSettingsFieldAdmissionReturn, IpcOperatorEscalationSettingsSchemaVersion,
    IpcOperatorEscalationSettingsSchemaVersionAdmissionReturn, SettingsJsonValueKind,
    SettingsJsonValueKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    domain: IpcOperatorEscalationSettingsDomain,
    name_fn: fn(T) -> &'static str,
    name: &str,
) -> Result<T, IpcOperatorEscalationSettingsError> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(IpcOperatorEscalationSettingsError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    domain: IpcOperatorEscalationSettingsDomain,
    wire_code_fn: fn(T) -> u8,
    wire_code: u8,
) -> Result<T, IpcOperatorEscalationSettingsError> {
    for &candidate in all {
        if wire_code_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(IpcOperatorEscalationSettingsError::UnknownWireCode { domain, wire_code })
}

impl IpcOperatorEscalationSettingsDomain {
    /// Complete ordered array of all five settings closed-set domain identifiers.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::Schema,
        Self::Transport,
        Self::Field,
        Self::ValueKind,
    ];

    /// Total canonical lowercase snake-case spelling for this settings domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Schema => "schema",
            Self::Transport => "transport",
            Self::Field => "field",
            Self::ValueKind => "value_kind",
        }
    }

    /// Distinct nonzero `u8` wire code for this settings domain (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Schema => 2_u8,
            Self::Transport => 3_u8,
            Self::Field => 4_u8,
            Self::ValueKind => 5_u8,
        }
    }

    /// Admits canonical boundary text into [`IpcOperatorEscalationSettingsDomain`].
    pub fn try_from_name(name: &str) -> IpcOperatorEscalationSettingsDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::Domain, Self::name, name)
    }

    /// Admits a nonzero `u8` wire code into [`IpcOperatorEscalationSettingsDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> IpcOperatorEscalationSettingsDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::Domain, Self::wire_code, wire_code)
    }
}

impl TryFrom<&str> for IpcOperatorEscalationSettingsDomain {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: &str) -> IpcOperatorEscalationSettingsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IpcOperatorEscalationSettingsDomain {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: u8) -> IpcOperatorEscalationSettingsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IpcOperatorEscalationSettingsSchemaVersion {
    /// Complete ordered array of all admitted settings schema versions.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling for this schema version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire code for this schema version (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits canonical boundary text into [`IpcOperatorEscalationSettingsSchemaVersion`].
    pub fn try_from_name(name: &str) -> IpcOperatorEscalationSettingsSchemaVersionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            IpcOperatorEscalationSettingsDomain::Schema,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`IpcOperatorEscalationSettingsSchemaVersion`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> IpcOperatorEscalationSettingsSchemaVersionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            IpcOperatorEscalationSettingsDomain::Schema,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for IpcOperatorEscalationSettingsSchemaVersion {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: &str) -> IpcOperatorEscalationSettingsSchemaVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IpcOperatorEscalationSettingsSchemaVersion {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: u8) -> IpcOperatorEscalationSettingsSchemaVersionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl EscalationSinkTransportKind {
    /// Complete ordered array of all local-only IPC sink transports.
    pub const ALL: [Self; 2] = [Self::UnixDomainSocket, Self::WindowsNamedPipe];

    /// Total canonical lowercase snake-case spelling for this transport kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnixDomainSocket => "unix_domain_socket",
            Self::WindowsNamedPipe => "windows_named_pipe",
        }
    }

    /// Distinct nonzero `u8` wire code for this transport kind (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnixDomainSocket => 1_u8,
            Self::WindowsNamedPipe => 2_u8,
        }
    }

    /// Admits canonical boundary text into [`EscalationSinkTransportKind`].
    pub fn try_from_name(name: &str) -> EscalationSinkTransportKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            IpcOperatorEscalationSettingsDomain::Transport,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`EscalationSinkTransportKind`].
    pub fn try_from_wire_code(wire_code: u8) -> EscalationSinkTransportKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            IpcOperatorEscalationSettingsDomain::Transport,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for EscalationSinkTransportKind {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: &str) -> EscalationSinkTransportKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for EscalationSinkTransportKind {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: u8) -> EscalationSinkTransportKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl IpcOperatorEscalationSettingsField {
    /// Complete ordered array of all six declared settings JSON keys.
    pub const ALL: [Self; 6] = [
        Self::SchemaVersion,
        Self::SinkTransport,
        Self::SinkEndpoint,
        Self::MaxAlertFrameBytes,
        Self::MaxReceiptFrameBytes,
        Self::CallDeadlineMillis,
    ];

    /// Total canonical lowercase snake-case JSON key spelling for this settings field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::SinkTransport => "sink_transport",
            Self::SinkEndpoint => "sink_endpoint",
            Self::MaxAlertFrameBytes => "max_alert_frame_bytes",
            Self::MaxReceiptFrameBytes => "max_receipt_frame_bytes",
            Self::CallDeadlineMillis => "call_deadline_millis",
        }
    }

    /// Distinct nonzero `u8` wire code for this settings field (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchemaVersion => 1_u8,
            Self::SinkTransport => 2_u8,
            Self::SinkEndpoint => 3_u8,
            Self::MaxAlertFrameBytes => 4_u8,
            Self::MaxReceiptFrameBytes => 5_u8,
            Self::CallDeadlineMillis => 6_u8,
        }
    }

    /// Admits canonical boundary text into [`IpcOperatorEscalationSettingsField`].
    pub fn try_from_name(name: &str) -> IpcOperatorEscalationSettingsFieldAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            IpcOperatorEscalationSettingsDomain::Field,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`IpcOperatorEscalationSettingsField`].
    pub fn try_from_wire_code(wire_code: u8) -> IpcOperatorEscalationSettingsFieldAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            IpcOperatorEscalationSettingsDomain::Field,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for IpcOperatorEscalationSettingsField {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: &str) -> IpcOperatorEscalationSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for IpcOperatorEscalationSettingsField {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: u8) -> IpcOperatorEscalationSettingsFieldAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SettingsJsonValueKind {
    /// Complete ordered array of all expected JSON value kinds.
    pub const ALL: [Self; 2] = [Self::Text, Self::UnsignedInteger];

    /// Total canonical lowercase snake-case spelling for this JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::UnsignedInteger => "unsigned_integer",
        }
    }

    /// Distinct nonzero `u8` wire code for this JSON value kind (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Text => 1_u8,
            Self::UnsignedInteger => 2_u8,
        }
    }

    /// Admits canonical boundary text into [`SettingsJsonValueKind`].
    pub fn try_from_name(name: &str) -> SettingsJsonValueKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            IpcOperatorEscalationSettingsDomain::ValueKind,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`SettingsJsonValueKind`].
    pub fn try_from_wire_code(wire_code: u8) -> SettingsJsonValueKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            IpcOperatorEscalationSettingsDomain::ValueKind,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SettingsJsonValueKind {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: &str) -> SettingsJsonValueKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SettingsJsonValueKind {
    type Error = IpcOperatorEscalationSettingsError;

    fn try_from(value: u8) -> SettingsJsonValueKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
