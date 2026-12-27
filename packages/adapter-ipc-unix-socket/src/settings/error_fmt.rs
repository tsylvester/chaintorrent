//! Secret-free [`std::fmt::Display`] and [`std::error::Error`] implementations for [`super::UnixSocketIpcSettingsError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::UnixSocketIpcSettingsError;

impl Display for UnixSocketIpcSettingsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySettingsDocument => {
                f.write_str("unix socket ipc settings document must not be empty")
            }
            Self::SettingsDocumentExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "unix socket ipc settings document size {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::MalformedJsonDocument => {
                f.write_str("unix socket ipc settings document is not valid utf-8 json")
            }
            Self::RootMustBeJsonObject => {
                f.write_str("unix socket ipc settings document root must be a json object")
            }
            Self::UnknownSettingsField => {
                f.write_str("unix socket ipc settings document contains an unrecognized field")
            }
            Self::MissingRequiredField { field } => write!(
                f,
                "unix socket ipc settings document is missing required field '{}'",
                field.name()
            ),
            Self::UnsupportedSchemaVersion => {
                f.write_str("unix socket ipc settings schema_version is not supported")
            }
            Self::InvalidFieldType { field, expected } => write!(
                f,
                "unix socket ipc settings field '{}' must have json type '{}'",
                field.name(),
                expected.name()
            ),
            Self::IntegerOutOfTypeRange { field } => write!(
                f,
                "unix socket ipc settings integer field '{}' is out of exact unsigned range",
                field.name()
            ),
            Self::DuplicateListEntry { field } => write!(
                f,
                "unix socket ipc settings list field '{}' contains a duplicate canonical entry",
                field.name()
            ),
            Self::AuthMechanismRefusesAuthorityTier { mechanism, tier } => write!(
                f,
                "unix socket ipc auth mechanism '{}' does not admit caller authority tier '{}'",
                mechanism.name(),
                tier.name()
            ),
            Self::MissingControlAuthTokenLengthForTokenFile => f.write_str(
                "control_auth_token_bytes is required when user_only_token_file authentication is selected",
            ),
            Self::UnexpectedControlAuthTokenLengthForMechanism { mechanism } => write!(
                f,
                "control_auth_token_bytes is not permitted for auth mechanism '{}'",
                mechanism.name()
            ),
            Self::ControlAuthTokenLengthOutOfRange {
                declared_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "control_auth_token_bytes {declared_bytes} is outside allowed range {min_bytes}..={max_bytes}"
            ),
            Self::MissingPresenceNonceLengthForEscalation => f.write_str(
                "presence_nonce_bytes is required when local-presence escalation is enabled",
            ),
            Self::UnexpectedPresenceNonceLengthWithoutEscalation => f.write_str(
                "presence_nonce_bytes is not permitted without local-presence escalation",
            ),
            Self::PresenceNonceLengthOutOfRange {
                declared_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "presence_nonce_bytes {declared_bytes} is outside allowed range {min_bytes}..={max_bytes}"
            ),
            Self::MissingPendingPresenceNoncesForEscalation => f.write_str(
                "max_pending_presence_nonces is required when local-presence escalation is enabled",
            ),
            Self::UnexpectedPendingPresenceNoncesWithoutEscalation => f.write_str(
                "max_pending_presence_nonces is not permitted without local-presence escalation",
            ),
            Self::PendingPresenceNoncesOutOfRange {
                count,
                min_count,
                max_count,
            } => write!(
                f,
                "max_pending_presence_nonces {count} is outside allowed range {min_count}..={max_count}"
            ),
            Self::ConcurrentConnectionsOutOfRange {
                count,
                min_count,
                max_count,
            } => write!(
                f,
                "max_concurrent_connections {count} is outside allowed range {min_count}..={max_count}"
            ),
            Self::Declaration(inner) => write!(
                f,
                "unix socket ipc settings declaration validation failed: {inner}"
            ),
        }
    }
}

impl Error for UnixSocketIpcSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::EmptySettingsDocument
            | Self::SettingsDocumentExceedsMaximum { .. }
            | Self::MalformedJsonDocument
            | Self::RootMustBeJsonObject
            | Self::UnknownSettingsField
            | Self::MissingRequiredField { .. }
            | Self::UnsupportedSchemaVersion
            | Self::InvalidFieldType { .. }
            | Self::IntegerOutOfTypeRange { .. }
            | Self::DuplicateListEntry { .. }
            | Self::AuthMechanismRefusesAuthorityTier { .. }
            | Self::MissingControlAuthTokenLengthForTokenFile
            | Self::UnexpectedControlAuthTokenLengthForMechanism { .. }
            | Self::ControlAuthTokenLengthOutOfRange { .. }
            | Self::MissingPresenceNonceLengthForEscalation
            | Self::UnexpectedPresenceNonceLengthWithoutEscalation
            | Self::PresenceNonceLengthOutOfRange { .. }
            | Self::MissingPendingPresenceNoncesForEscalation
            | Self::UnexpectedPendingPresenceNoncesWithoutEscalation
            | Self::PendingPresenceNoncesOutOfRange { .. }
            | Self::ConcurrentConnectionsOutOfRange { .. } => None,
        }
    }
}
