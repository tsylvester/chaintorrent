//! Secret-free `Display` and `std::error::Error` implementations for [`super::Aes256GcmAtRestDeclarationError`].

use std::error::Error;
use std::fmt;

use super::interface::Aes256GcmAtRestDeclarationError;

impl fmt::Display for Aes256GcmAtRestDeclarationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortDeclaration(source) => write!(
                formatter,
                "AES-256-GCM at-rest port declaration refused: {source}"
            ),
            Self::InnerEntropyDeclaration(source) => write!(
                formatter,
                "AES-256-GCM inner entropy-port declaration refused: {source}"
            ),
            Self::InnerClockDeclaration(source) => write!(
                formatter,
                "AES-256-GCM inner clock-port declaration refused: {source}"
            ),
            Self::OperationNotAdmittedByHolderScope { operation } => write!(
                formatter,
                "AES-256-GCM at-rest operation '{}' is not admitted by holder scope",
                operation.name()
            ),
            Self::PurposeNotAdmittedByHolderScope { purpose } => write!(
                formatter,
                "AES-256-GCM at-rest custody purpose '{}' is not admitted by holder scope",
                purpose.name()
            ),
            Self::DeviceRoleNotAdmittedByHolderScope { role } => write!(
                formatter,
                "AES-256-GCM at-rest device custody role '{}' is not admitted by holder scope",
                role.name()
            ),
            Self::ContextFormNotAdmittedByHolderScope { context_form } => write!(
                formatter,
                "AES-256-GCM at-rest context form '{}' is not admitted by holder scope",
                context_form.name()
            ),
            Self::PlaintextExceedsHolderMaxBytes {
                required_max_bytes,
                holder_max_plaintext_bytes,
            } => write!(
                formatter,
                "AES-256-GCM at-rest plaintext maximum width {required_max_bytes} bytes exceeds holder ceiling {holder_max_plaintext_bytes} bytes"
            ),
            Self::InsufficientInnerClockAuthorityScope {
                required_scope,
                granted_scope,
            } => write!(
                formatter,
                "AES-256-GCM inner clock-port authority scope '{}' does not permit required scope '{}'",
                granted_scope.name(),
                required_scope.name()
            ),
            Self::UnsupportedInnerClockRequestForm { required_form } => write!(
                formatter,
                "AES-256-GCM inner clock-port declaration does not accept required operation form '{}'",
                required_form.operation_kind().name()
            ),
        }
    }
}

impl Error for Aes256GcmAtRestDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PortDeclaration(source) => Some(source),
            Self::InnerEntropyDeclaration(source) => Some(source),
            Self::InnerClockDeclaration(source) => Some(source),
            Self::OperationNotAdmittedByHolderScope { .. }
            | Self::PurposeNotAdmittedByHolderScope { .. }
            | Self::DeviceRoleNotAdmittedByHolderScope { .. }
            | Self::ContextFormNotAdmittedByHolderScope { .. }
            | Self::PlaintextExceedsHolderMaxBytes { .. }
            | Self::InsufficientInnerClockAuthorityScope { .. }
            | Self::UnsupportedInnerClockRequestForm { .. } => None,
        }
    }
}
