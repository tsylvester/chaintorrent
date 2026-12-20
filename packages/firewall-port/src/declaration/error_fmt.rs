//! Secret-free [`Display`] and [`Error`] implementations for [`FirewallDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    FirewallDeclarationError, FirewallPresenceSlotFormDescriptor, FirewallStageEffectMode,
};

impl Display for FirewallDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper error: {inner}"),
            Self::IdempotencyPrimitive(inner) => write!(f, "idempotency primitive error: {inner}"),
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity error: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized firewall identifier name {unrecognized_name:?} in domain {}",
                domain.name()
            ),
            Self::EmptyRuleLabel => write!(f, "firewall rule label must not be empty"),
            Self::RuleLabelExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "firewall rule label length {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidRuleLabelSyntax {
                offending_byte,
                byte_offset,
            } => write!(
                f,
                "firewall rule label contains invalid byte 0x{offending_byte:02x} at offset {byte_offset}"
            ),
            Self::ZeroFirewallPort => write!(f, "firewall listening port must not be 0"),
            Self::InvertedPortRange {
                start_port,
                end_port,
            } => write!(
                f,
                "inverted firewall port range {start_port}..={end_port}: start exceeds end"
            ),
            Self::PortRangeCountMismatchForSelectionMode {
                mode,
                port_count,
                max_explicit_span,
            } => write!(
                f,
                "firewall port range count {port_count} violates selection mode {} (max explicit span {max_explicit_span})",
                mode.name()
            ),
            Self::BogonInterfaceEndpointRefused { reachability } => write!(
                f,
                "specific firewall interface endpoint refused due to reachability {}",
                reachability.name()
            ),
            Self::AbsentPresenceFormCarriesNoNonce => write!(
                f,
                "presence slot form {} carries no single-use presence nonce",
                FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery.name()
            ),
            Self::AllZeroPresenceNonce {
                declared_byte_length,
            } => write!(
                f,
                "all-zero presence-confirmation nonce refused for declared byte length {declared_byte_length}"
            ),
            Self::IncompatibleOperationAndEffectMode {
                operation,
                effect_mode,
            } => match effect_mode {
                FirewallStageEffectMode::ReadOnlyInspection => write!(
                    f,
                    "firewall operation {} is incompatible with read-only inspection effect mode",
                    operation.name()
                ),
                FirewallStageEffectMode::IrreversibleMutation { finality_mode } => write!(
                    f,
                    "firewall operation {} is incompatible with irreversible mutation finality mode {}",
                    operation.name(),
                    finality_mode.name()
                ),
            },
            Self::DisabledConsentPolicyForbidsMutation { operation } => write!(
                f,
                "disabled consent policy forbids firewall mutation operation {}",
                operation.name()
            ),
            Self::InterfaceScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "firewall interface scope mismatch: expected {}, got {}",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::SpecificEndpointPortOutsideRange {
                endpoint_port,
                range,
            } => write!(
                f,
                "specific firewall interface endpoint port {endpoint_port} lies outside range {range}"
            ),
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "authorizing principal form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IncompatibleExecutionScope { operation, scope } => write!(
                f,
                "firewall operation {} does not admit execution idempotency scope {}",
                operation.name(),
                scope.name()
            ),
            Self::CrossSlotPresenceViolation {
                operation,
                presence_form,
            } => write!(
                f,
                "firewall operation {} violates cross-slot presence requirement with slot form {}",
                operation.name(),
                presence_form.name()
            ),
            Self::EmptyAcceptedSlotForms { slot } => write!(
                f,
                "firewall member declaration must accept at least one form for input slot {}",
                slot.name()
            ),
            Self::MissingMandatoryCrossSlotRelation { relation } => write!(
                f,
                "firewall member declaration omits mandatory cross-slot relation {}",
                relation.name()
            ),
            Self::DeclaredRuleFormPlatformMismatch {
                declared_identifier,
                offending_platform,
            } => write!(
                f,
                "firewall member declaration for {} contains rule form targeting {}",
                declared_identifier.name(),
                offending_platform.name()
            ),
            Self::UnsatisfiableDeclaredCrossSlotForms { operation } => write!(
                f,
                "declared firewall rule form for operation {} has no satisfying presence slot form",
                operation.name()
            ),
            Self::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports,
                envelope_port_count,
            } => write!(
                f,
                "invalid max_explicit_range_ports {max_explicit_range_ports} for admitted port envelope count {envelope_port_count}"
            ),
            Self::EmptySupportedFinalityModes => write!(
                f,
                "firewall member declaration must support at least one finality mode"
            ),
            Self::FinalizerFormRequiresCompensableFinality => write!(
                f,
                "declared finalize_provisional_rule form requires compensable finality mode"
            ),
            Self::PostEffectRefusalRequiresStrictlyCompensableFinality => write!(
                f,
                "post-provisional-effect refusal posture requires strictly compensable finality mode"
            ),
            Self::MissingRequiredCrashRepetition { required } => write!(
                f,
                "firewall member declaration omits required crash repetition behavior {}",
                required.name()
            ),
        }
    }
}

impl Error for FirewallDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::EmptyRuleLabel
            | Self::RuleLabelExceedsMaximum { .. }
            | Self::InvalidRuleLabelSyntax { .. }
            | Self::ZeroFirewallPort
            | Self::InvertedPortRange { .. }
            | Self::PortRangeCountMismatchForSelectionMode { .. }
            | Self::BogonInterfaceEndpointRefused { .. }
            | Self::AbsentPresenceFormCarriesNoNonce
            | Self::AllZeroPresenceNonce { .. }
            | Self::IncompatibleOperationAndEffectMode { .. }
            | Self::DisabledConsentPolicyForbidsMutation { .. }
            | Self::InterfaceScopeMismatch { .. }
            | Self::SpecificEndpointPortOutsideRange { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::IncompatibleExecutionScope { .. }
            | Self::CrossSlotPresenceViolation { .. }
            | Self::EmptyAcceptedSlotForms { .. }
            | Self::MissingMandatoryCrossSlotRelation { .. }
            | Self::DeclaredRuleFormPlatformMismatch { .. }
            | Self::UnsatisfiableDeclaredCrossSlotForms { .. }
            | Self::InvalidMaxExplicitRangePorts { .. }
            | Self::EmptySupportedFinalityModes
            | Self::FinalizerFormRequiresCompensableFinality
            | Self::PostEffectRefusalRequiresStrictlyCompensableFinality
            | Self::MissingRequiredCrashRepetition { .. } => None,
        }
    }
}
