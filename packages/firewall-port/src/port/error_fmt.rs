//! Secret-free [`Display`] and [`Error`] implementations for [`FirewallPortConstructionError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::FirewallPortConstructionError;
use super::output_and_error::output_form_variant_name;

impl Display for FirewallPortConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(inner) => write!(f, "firewall declaration error: {inner}"),
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized firewall port identifier name {unrecognized_name:?} in domain {}",
                domain.name()
            ),
            Self::ReclaimedLeaseRequiresIrreversibleEffect { fencing_token } => write!(
                f,
                "reclaimed lease fencing token {} requires an irreversible firewall effect",
                fencing_token.sequence()
            ),
            Self::AppliedStatusMismatch {
                output_form,
                expected_status,
                actual_status,
            } => write!(
                f,
                "firewall output form {} requires applied status {}, got {}",
                output_form_variant_name(*output_form),
                expected_status.name(),
                actual_status.name()
            ),
            Self::UnexpectedFencingTokenOnReadOnlyOutput { fencing_token } => write!(
                f,
                "read-only firewall output forbids settled fencing token {}",
                fencing_token.sequence()
            ),
            Self::MissingSettledFencingToken { output_form } => write!(
                f,
                "mutating firewall output form {} requires a settled fencing token",
                output_form_variant_name(*output_form)
            ),
            Self::OutputInterfaceScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "firewall output interface scope mismatch: expected {}, got {}",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::SpecificEndpointPortOutsideEffectiveRange {
                endpoint_port,
                effective_range,
            } => write!(
                f,
                "specific firewall output endpoint port {endpoint_port} lies outside effective range {effective_range}"
            ),
            Self::IncompatiblePortMappingStatus {
                policy,
                applied_status,
                status,
            } => write!(
                f,
                "port mapping status {} is incompatible with policy {} and applied status {}",
                status.name(),
                policy.name(),
                applied_status.name()
            ),
            Self::IncompatibleConsentTraceDisposition {
                output_form,
                disposition,
            } => write!(
                f,
                "consent trace disposition {} is incompatible with output form {}",
                disposition.name(),
                output_form_variant_name(*output_form)
            ),
            Self::OutputPrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "firewall output authorizing principal form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::OutputFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "firewall output form mismatch: expected {}, got {}",
                output_form_variant_name(*expected_form),
                output_form_variant_name(*actual_form)
            ),
            Self::OutputRuleLabelMismatch {
                expected_label,
                actual_label,
            } => write!(
                f,
                "firewall output rule label mismatch: expected {}, got {}",
                expected_label.as_str(),
                actual_label.as_str()
            ),
            Self::OutputAuthorizingPrincipalMismatch {
                expected_principal,
                actual_principal,
            } => write!(
                f,
                "firewall output authorizing principal mismatch: expected form {}, got form {}",
                expected_principal.form_descriptor().name(),
                actual_principal.form_descriptor().name()
            ),
            Self::EffectivePortRangeOutsideRequested {
                selection_mode,
                requested_range,
                effective_range,
            } => write!(
                f,
                "effective port range {effective_range} violates requested range {requested_range} under selection mode {}",
                selection_mode.name()
            ),
            Self::EffectiveInterfaceTargetMismatch {
                selection_mode,
                requested_target,
                effective_target,
            } => write!(
                f,
                "effective interface target scope {} diverges from requested target scope {} under selection mode {}",
                effective_target.scope().name(),
                requested_target.scope().name(),
                selection_mode.name()
            ),
        }
    }
}

impl Error for FirewallPortConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::ReclaimedLeaseRequiresIrreversibleEffect { .. }
            | Self::AppliedStatusMismatch { .. }
            | Self::UnexpectedFencingTokenOnReadOnlyOutput { .. }
            | Self::MissingSettledFencingToken { .. }
            | Self::OutputInterfaceScopeMismatch { .. }
            | Self::SpecificEndpointPortOutsideEffectiveRange { .. }
            | Self::IncompatiblePortMappingStatus { .. }
            | Self::IncompatibleConsentTraceDisposition { .. }
            | Self::OutputPrincipalFormMismatch { .. }
            | Self::OutputFormMismatch { .. }
            | Self::OutputRuleLabelMismatch { .. }
            | Self::OutputAuthorizingPrincipalMismatch { .. }
            | Self::EffectivePortRangeOutsideRequested { .. }
            | Self::EffectiveInterfaceTargetMismatch { .. } => None,
        }
    }
}
