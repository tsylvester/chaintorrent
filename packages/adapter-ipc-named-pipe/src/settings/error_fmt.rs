//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::NamedPipeIpcSettingsError`].

use std::error::Error;
use std::fmt;

use super::interface::NamedPipeIpcSettingsError;

impl fmt::Display for NamedPipeIpcSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySettingsDocument => {
                write!(formatter, "named-pipe settings document is empty")
            }
            Self::SettingsDocumentExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "named-pipe settings document length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::MalformedJsonDocument => {
                write!(formatter, "named-pipe settings document is malformed JSON")
            }
            Self::RootMustBeJsonObject => {
                write!(formatter, "named-pipe settings root must be a JSON object")
            }
            Self::UnknownSettingsField => {
                write!(
                    formatter,
                    "named-pipe settings object contains an unknown field"
                )
            }
            Self::MissingRequiredField { field } => write!(
                formatter,
                "named-pipe settings missing required field '{}'",
                field.name()
            ),
            Self::UnsupportedSchemaVersion => {
                write!(
                    formatter,
                    "named-pipe settings schema version is unsupported"
                )
            }
            Self::InvalidFieldType { field, expected } => write!(
                formatter,
                "named-pipe settings field '{}' expects JSON {}",
                field.name(),
                expected.name()
            ),
            Self::IntegerOutOfTypeRange { field } => write!(
                formatter,
                "named-pipe settings field '{}' integer is out of target range",
                field.name()
            ),
            Self::DuplicateListEntry { field } => write!(
                formatter,
                "named-pipe settings field '{}' contains a duplicate entry",
                field.name()
            ),
            Self::AuthMechanismRefusesAuthorityTier { mechanism, tier } => write!(
                formatter,
                "control auth mechanism '{}' refuses authority tier '{}'",
                mechanism.name(),
                tier.name()
            ),
            Self::MissingControlAuthTokenLengthForTokenFile => write!(
                formatter,
                "user_only_token_file requires control_auth_token_bytes"
            ),
            Self::UnexpectedControlAuthTokenLengthForMechanism { mechanism } => write!(
                formatter,
                "control_auth_token_bytes is forbidden for auth mechanism '{}'",
                mechanism.name()
            ),
            Self::ControlAuthTokenLengthOutOfRange {
                declared_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                formatter,
                "control_auth_token_bytes {declared_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::MissingPresenceNonceLengthForEscalation => write!(
                formatter,
                "local-presence escalation requires presence_nonce_bytes"
            ),
            Self::UnexpectedPresenceNonceLengthWithoutEscalation => write!(
                formatter,
                "presence_nonce_bytes is forbidden without local-presence escalation"
            ),
            Self::PresenceNonceLengthOutOfRange {
                declared_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                formatter,
                "presence_nonce_bytes {declared_bytes} is outside {min_bytes}..={max_bytes}"
            ),
            Self::MissingPendingPresenceNoncesForEscalation => write!(
                formatter,
                "local-presence escalation requires max_pending_presence_nonces"
            ),
            Self::UnexpectedPendingPresenceNoncesWithoutEscalation => write!(
                formatter,
                "max_pending_presence_nonces is forbidden without local-presence escalation"
            ),
            Self::PendingPresenceNoncesOutOfRange {
                count,
                min_count,
                max_count,
            } => write!(
                formatter,
                "max_pending_presence_nonces {count} is outside {min_count}..={max_count}"
            ),
            Self::ConcurrentConnectionsOutOfRange {
                count,
                min_count,
                max_count,
            } => write!(
                formatter,
                "max_concurrent_connections {count} is outside {min_count}..={max_count}"
            ),
            Self::Declaration(inner) => write!(formatter, "ipc declaration refusal: {inner}"),
        }
    }
}

impl Error for NamedPipeIpcSettingsError {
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
