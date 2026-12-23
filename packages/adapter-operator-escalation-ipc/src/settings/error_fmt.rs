//! Secret-free [`core::fmt::Display`] and [`std::error::Error`] implementations for [`super::IpcOperatorEscalationSettingsError`] (`XA-04`, `RO-05`).

use std::error::Error;
use std::fmt;

use operator_escalation_port::declaration::OperatorEscalationIdentifier;

use super::interface::IpcOperatorEscalationSettingsError;

impl fmt::Display for IpcOperatorEscalationSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = OperatorEscalationIdentifier::Ipc.name();
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name: _,
            } => write!(
                formatter,
                "{member} settings admission refused unrecognized identifier name in domain '{}'",
                domain.name(),
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "{member} settings admission refused unknown wire code {wire_code} in domain '{}'",
                domain.name(),
            ),
            Self::DocumentNotJsonObject => write!(
                formatter,
                "{member} settings admission requires a JSON object document",
            ),
            Self::UnknownSettingsField { field_name: _ } => write!(
                formatter,
                "{member} settings admission refused unknown settings field; remove undeclared keys",
            ),
            Self::MissingRequiredField { field } => write!(
                formatter,
                "{member} settings admission missing required field '{}'",
                field.name(),
            ),
            Self::InvalidFieldType {
                field,
                expected_kind,
            } => write!(
                formatter,
                "{member} settings admission field '{}' must be a JSON '{}'",
                field.name(),
                expected_kind.name(),
            ),
            Self::SettingOutOfBounds {
                field,
                actual_value,
                min_value,
                max_value,
            } => write!(
                formatter,
                "{member} settings admission field '{}' value {actual_value} is outside inclusive bounds {min_value}..={max_value}",
                field.name(),
            ),
            Self::EmptySinkEndpoint { transport } => write!(
                formatter,
                "{member} settings admission refused empty sink endpoint for transport '{}'",
                transport.name(),
            ),
            Self::SinkEndpointWhitespaceOrControl { transport } => write!(
                formatter,
                "{member} settings admission refused sink endpoint with leading/trailing whitespace or control bytes for transport '{}'",
                transport.name(),
            ),
            Self::SinkEndpointLengthOutOfBounds {
                transport,
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                formatter,
                "{member} settings admission sink endpoint length {actual_bytes} bytes for transport '{}' is outside inclusive bounds {min_bytes}..={max_bytes}",
                transport.name(),
            ),
            Self::SinkEndpointForbiddenSyntax { transport } => write!(
                formatter,
                "{member} settings admission refused sink endpoint violating local-only canonical syntax for transport '{}'",
                transport.name(),
            ),
        }
    }
}

impl Error for IpcOperatorEscalationSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
