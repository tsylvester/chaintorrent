//! [`std::fmt::Display`] and [`std::error::Error`] implementations for [`super::interface::OsClockDeclarationError`].

use super::interface::OsClockDeclarationError;

impl std::fmt::Display for OsClockDeclarationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthorityScopeWideningRefused {
                current_scope,
                requested_scope,
            } => write!(
                f,
                "OS clock authority scope widening refused: current scope {} does not permit requested scope {}",
                current_scope.name(),
                requested_scope.name()
            ),
            Self::NarrowedFormNotAcceptedByParent { offending_form } => write!(
                f,
                "OS clock narrowed request form ({}) is not accepted by parent declaration",
                offending_form.operation_kind().name()
            ),
            Self::ClockDeclaration(source) => {
                write!(f, "OS clock declaration refused: {source}")
            }
        }
    }
}

impl std::error::Error for OsClockDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ClockDeclaration(source) => Some(source),
            Self::AuthorityScopeWideningRefused { .. }
            | Self::NarrowedFormNotAcceptedByParent { .. } => None,
        }
    }
}
