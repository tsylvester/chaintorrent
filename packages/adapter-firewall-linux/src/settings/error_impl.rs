//! `Display` and `Error::source` implementations for [`LinuxFirewallSettingsError`] in [`super`].

use std::error::Error;
use std::fmt;

use super::interface::LinuxFirewallSettingsError;

impl fmt::Display for LinuxFirewallSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FirewallDeclaration(inner) => {
                write!(f, "linux firewall settings declaration refusal: {inner}")
            }
            Self::DocumentExceedsMaximumBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "linux firewall settings document size {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidJsonEncoding => {
                f.write_str("linux firewall settings document is not valid UTF-8 JSON")
            }
            Self::DocumentExceedsMaximumDepth { max_depth } => write!(
                f,
                "linux firewall settings document nesting depth exceeds maximum {max_depth}"
            ),
            Self::DocumentNotJsonObject => {
                f.write_str("linux firewall settings root document must be a JSON object")
            }
            Self::TooManyObjectKeys {
                actual_keys,
                max_keys,
            } => write!(
                f,
                "linux firewall settings object has {actual_keys} keys exceeding maximum {max_keys}"
            ),
            Self::UnknownSettingKey { key } => {
                write!(f, "unknown linux firewall settings key: {key}")
            }
            Self::UnknownPortEnvelopeKey { key } => {
                write!(f, "unknown linux firewall port envelope key: {key}")
            }
            Self::InvalidFieldType { field } => write!(
                f,
                "invalid JSON type for linux firewall setting {}",
                field.name()
            ),
            Self::InvalidPortEnvelopeFieldType { field } => write!(
                f,
                "invalid JSON type for linux firewall port envelope field {}",
                field.name()
            ),
            Self::MissingPortEnvelopeField { field } => write!(
                f,
                "missing required linux firewall port envelope field {}",
                field.name()
            ),
            Self::IntegerOutOfU16Range { field } => write!(
                f,
                "integer value out of u16 range for linux firewall setting {}",
                field.name()
            ),
            Self::PortOutOfU16Range { field } => write!(
                f,
                "port value out of u16 range for linux firewall port envelope field {}",
                field.name()
            ),
            Self::UnknownBackendName { unrecognized_name } => {
                write!(f, "unknown linux firewall backend: {unrecognized_name}")
            }
            Self::EmptyChainName => f.write_str("linux firewall chain name must not be empty"),
            Self::ChainNameExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "linux firewall chain name length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidChainNameSyntax {
                offending_byte,
                byte_offset,
            } => write!(
                f,
                "invalid linux firewall chain name byte 0x{offending_byte:02x} at offset {byte_offset}"
            ),
            Self::RulePrefixExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "linux firewall rule prefix length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::PrivilegedPortEnvelopeRefused {
                start_port,
                min_unprivileged_port,
            } => write!(
                f,
                "linux firewall port envelope start {start_port} below unprivileged floor {min_unprivileged_port}"
            ),
            Self::PrivilegedPortsRequireElevatedScope => f.write_str(
                "linux firewall privileged ports require elevated_system_rule privilege scope",
            ),
            Self::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports,
                envelope_port_count,
                max_allowed_span,
            } => write!(
                f,
                "linux firewall max_explicit_range_ports {max_explicit_range_ports} invalid for envelope count {envelope_port_count} and span ceiling {max_allowed_span}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "linux firewall call deadline {actual_millis}ms outside {min_millis}..={max_millis}ms"
            ),
        }
    }
}

impl Error for LinuxFirewallSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FirewallDeclaration(inner) => Some(inner),
            Self::DocumentExceedsMaximumBytes { .. }
            | Self::InvalidJsonEncoding
            | Self::DocumentExceedsMaximumDepth { .. }
            | Self::DocumentNotJsonObject
            | Self::TooManyObjectKeys { .. }
            | Self::UnknownSettingKey { .. }
            | Self::UnknownPortEnvelopeKey { .. }
            | Self::InvalidFieldType { .. }
            | Self::InvalidPortEnvelopeFieldType { .. }
            | Self::MissingPortEnvelopeField { .. }
            | Self::IntegerOutOfU16Range { .. }
            | Self::PortOutOfU16Range { .. }
            | Self::UnknownBackendName { .. }
            | Self::EmptyChainName
            | Self::ChainNameExceedsMaximum { .. }
            | Self::InvalidChainNameSyntax { .. }
            | Self::RulePrefixExceedsMaximum { .. }
            | Self::PrivilegedPortEnvelopeRefused { .. }
            | Self::PrivilegedPortsRequireElevatedScope
            | Self::InvalidMaxExplicitRangePorts { .. }
            | Self::CallDeadlineOutOfBounds { .. } => None,
        }
    }
}
