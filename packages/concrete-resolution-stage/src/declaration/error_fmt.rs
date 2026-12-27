//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::HedgedResolutionDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};

use super::interface::HedgedResolutionDeclarationError;

impl Display for HedgedResolutionDeclarationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::DeclarationDoesNotMatchCanonicalMember => write!(
                formatter,
                "supplied resolution stage member declaration does not match canonical hedged_resolution member"
            ),
            Self::InputFormModeMismatch {
                settings_mode,
                form_required_mode,
            } => write!(
                formatter,
                "resolution stage input form requires operating mode '{}' but admitted settings use '{}'",
                form_required_mode.name(),
                settings_mode.name()
            ),
            Self::InputFormNotAdmittedByMember { input_form } => write!(
                formatter,
                "resolution stage input form {input_form:?} is not admitted by canonical hedged_resolution member"
            ),
            Self::HealthProbeCustodyClassMismatch {
                expected_custody_class,
                actual_custody_class,
            } => write!(
                formatter,
                "active health probe secret custody class '{}' disagrees with admitted settings custody class '{}'",
                actual_custody_class.name(),
                expected_custody_class.name()
            ),
            Self::DeclarationPolicy(inner) => write!(
                formatter,
                "hedged resolution declaration policy error: {inner}"
            ),
        }
    }
}

impl Error for HedgedResolutionDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeclarationPolicy(inner) => Some(inner),
            Self::DeclarationDoesNotMatchCanonicalMember
            | Self::InputFormModeMismatch { .. }
            | Self::InputFormNotAdmittedByMember { .. }
            | Self::HealthProbeCustodyClassMismatch { .. } => None,
        }
    }
}
