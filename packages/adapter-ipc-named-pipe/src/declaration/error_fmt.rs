//! Secret-free `Display` and `std::error::Error` implementations for [`NamedPipeIpcDeclarationError`].

use std::fmt;

use super::interface::NamedPipeIpcDeclarationError;

impl fmt::Display for NamedPipeIpcDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PresenceNonceLengthOutOfRange {
                declared_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "named-pipe inner entropy presence nonce length {declared_bytes} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::IpcDeclaration(err) => {
                write!(f, "named-pipe IPC declaration validation failed: {err}")
            }
            Self::EntropyDeclaration(err) => {
                write!(
                    f,
                    "named-pipe inner entropy declaration validation failed: {err}"
                )
            }
        }
    }
}

impl std::error::Error for NamedPipeIpcDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PresenceNonceLengthOutOfRange { .. } => None,
            Self::IpcDeclaration(err) => Some(err),
            Self::EntropyDeclaration(err) => Some(err),
        }
    }
}
