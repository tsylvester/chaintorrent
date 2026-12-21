//! Secret-free [`Display`] and [`Error`] implementations for [`FirewallCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::{FirewallRuleFormDescriptor, FirewallStageEffectMode};

use super::interface::FirewallCompositionRefusal;

fn write_rule_form_summary(
    f: &mut Formatter<'_>,
    rule_form: FirewallRuleFormDescriptor,
) -> std::fmt::Result {
    let base = rule_form.base();
    write!(
        f,
        "{}(platform={}, protocol={}, port_mode={}, interface={}, port_mapping={}, consent={}, privilege={}, principal={})",
        rule_form.operation_kind().name(),
        base.platform.name(),
        base.protocol.name(),
        base.port_selection_mode.name(),
        base.interface_scope.name(),
        base.port_mapping.name(),
        rule_form.consent_policy().name(),
        base.privilege_scope.name(),
        base.principal_form.name(),
    )
}

fn write_effect_mode_summary(
    f: &mut Formatter<'_>,
    effect_mode: FirewallStageEffectMode,
) -> std::fmt::Result {
    match effect_mode {
        FirewallStageEffectMode::ReadOnlyInspection => f.write_str("read_only_inspection"),
        FirewallStageEffectMode::IrreversibleMutation { finality_mode } => {
            write!(f, "irreversible_mutation({})", finality_mode.name())
        }
    }
}

impl Display for FirewallCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PlatformMismatch {
                declared_identifier,
                actual_platform,
            } => write!(
                f,
                "firewall rule platform mismatch: declared member {}, actual rule platform {}",
                declared_identifier.name(),
                actual_platform.name()
            ),
            Self::PrincipalFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "firewall authorizing principal form mismatch: expected {}, actual {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IncompatibleOperationAndEffectMode {
                rule_operation,
                stage_effect_mode,
            } => {
                write!(
                    f,
                    "firewall rule operation {} is incompatible with stage effect mode ",
                    rule_operation.name()
                )?;
                write_effect_mode_summary(f, *stage_effect_mode)
            }
            Self::OperationKindMismatch {
                planned_operation,
                actual_operation,
            } => write!(
                f,
                "firewall operation kind mismatch: planned {}, actual {}",
                planned_operation.name(),
                actual_operation.name()
            ),
            Self::ConsentPolicyMismatch {
                planned_consent_policy,
                actual_consent_policy,
            } => write!(
                f,
                "firewall consent policy mismatch: planned {}, actual {}",
                planned_consent_policy.name(),
                actual_consent_policy.name()
            ),
            Self::PrivilegeScopeMismatch {
                planned_privilege_scope,
                actual_privilege_scope,
            } => write!(
                f,
                "firewall privilege scope mismatch: planned {}, actual {}",
                planned_privilege_scope.name(),
                actual_privilege_scope.name()
            ),
            Self::TransportProtocolMismatch {
                planned_protocol,
                actual_protocol,
            } => write!(
                f,
                "firewall transport protocol mismatch: planned {}, actual {}",
                planned_protocol.name(),
                actual_protocol.name()
            ),
            Self::PortSelectionModeMismatch {
                planned_mode,
                actual_mode,
            } => write!(
                f,
                "firewall port selection mode mismatch: planned {}, actual {}",
                planned_mode.name(),
                actual_mode.name()
            ),
            Self::InterfaceScopeMismatch {
                planned_scope,
                actual_scope,
            } => write!(
                f,
                "firewall interface scope mismatch: planned {}, actual {}",
                planned_scope.name(),
                actual_scope.name()
            ),
            Self::PortMappingPolicyMismatch {
                planned_policy,
                actual_policy,
            } => write!(
                f,
                "firewall port mapping policy mismatch: planned {}, actual {}",
                planned_policy.name(),
                actual_policy.name()
            ),
            Self::DisallowedInterfaceReachability {
                interface_scope,
                requested_reachability,
            } => write!(
                f,
                "firewall interface scope {} disallows peer IP reachability {}",
                interface_scope.name(),
                requested_reachability.name()
            ),
            Self::IncompatibleExecutionScope { operation, scope } => write!(
                f,
                "firewall operation {} does not admit execution idempotency scope {}",
                operation.name(),
                scope.name()
            ),
            Self::UnacceptedRuleForm {
                identifier,
                rejected_form,
            } => {
                write!(
                    f,
                    "firewall member {} does not accept rule form ",
                    identifier.name()
                )?;
                write_rule_form_summary(f, *rejected_form)
            }
            Self::CrossSlotRelationViolation {
                relation,
                rule_form,
                presence_form,
            } => {
                write!(
                    f,
                    "firewall cross-slot relation {} violated by rule form ",
                    relation.name()
                )?;
                write_rule_form_summary(f, *rule_form)?;
                write!(f, " with presence slot form {}", presence_form.name())
            }
            Self::UnacceptedPresenceForm {
                identifier,
                rejected_form,
            } => write!(
                f,
                "firewall member {} does not accept presence slot form {}",
                identifier.name(),
                rejected_form.name()
            ),
            Self::SecretMaterialForbiddenOnPresenceSlot { secret_form } => write!(
                f,
                "secret-backed single-use material {secret_form} is forbidden on firewall presence authorization slot"
            ),
            Self::PresenceSingleUseFormMismatch {
                expected_single_use_form,
                actual_single_use_form,
            } => match expected_single_use_form {
                Some(expected) => write!(
                    f,
                    "firewall presence single-use form mismatch: expected {expected}, actual {actual_single_use_form}"
                ),
                None => write!(
                    f,
                    "firewall presence single-use form mismatch: expected none, actual {actual_single_use_form}"
                ),
            },
            Self::PrivilegedPortRequiresElevatedScope {
                port_range,
                privilege_scope,
                min_unprivileged_port,
            } => write!(
                f,
                "firewall listening port range {port_range} below unprivileged threshold {min_unprivileged_port} requires elevated scope instead of {}",
                privilege_scope.name()
            ),
            Self::PortRangeOutsideMemberEnvelope {
                planned_range,
                admitted_envelope,
            } => write!(
                f,
                "firewall planned port range {planned_range} extends outside member admitted envelope {admitted_envelope}"
            ),
            Self::ExplicitPortSpanExceedsMemberMaximum {
                port_count,
                member_max_explicit_ports,
            } => write!(
                f,
                "firewall explicit port range span {port_count} exceeds member maximum {member_max_explicit_ports}"
            ),
            Self::UnsupportedFinalityMode {
                identifier,
                requested_finality,
            } => write!(
                f,
                "firewall member {} does not support finality mode {}",
                identifier.name(),
                requested_finality.name()
            ),
            Self::MissingCompensableCompanionForms {
                identifier,
                missing_compensate_form,
                missing_finalize_form,
            } => write!(
                f,
                "firewall member {} omits required compensable companion forms (missing_compensate_form={missing_compensate_form}, missing_finalize_form={missing_finalize_form})",
                identifier.name()
            ),
            Self::MissingCompensableSagaWiring {
                compensation_wired,
                finalizer_wired,
            } => write!(
                f,
                "provisional compensable firewall stage lacks required saga wiring (compensation_wired={compensation_wired}, finalizer_wired={finalizer_wired})"
            ),
            Self::ExtraneousSagaWiringOnNonProvisionalStage {
                operation,
                compensation_wired,
                finalizer_wired,
            } => write!(
                f,
                "non-provisional firewall stage {} carries extraneous saga wiring (compensation_wired={compensation_wired}, finalizer_wired={finalizer_wired})",
                operation.name()
            ),
            Self::ResumableStageNotDownstreamOfRefusalStages { operation } => write!(
                f,
                "resumable firewall stage {} must be strictly downstream of all post-admission refusal stages",
                operation.name()
            ),
        }
    }
}

impl Error for FirewallCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PlatformMismatch { .. }
            | Self::PrincipalFormMismatch { .. }
            | Self::IncompatibleOperationAndEffectMode { .. }
            | Self::OperationKindMismatch { .. }
            | Self::ConsentPolicyMismatch { .. }
            | Self::PrivilegeScopeMismatch { .. }
            | Self::TransportProtocolMismatch { .. }
            | Self::PortSelectionModeMismatch { .. }
            | Self::InterfaceScopeMismatch { .. }
            | Self::PortMappingPolicyMismatch { .. }
            | Self::DisallowedInterfaceReachability { .. }
            | Self::IncompatibleExecutionScope { .. }
            | Self::UnacceptedRuleForm { .. }
            | Self::CrossSlotRelationViolation { .. }
            | Self::UnacceptedPresenceForm { .. }
            | Self::SecretMaterialForbiddenOnPresenceSlot { .. }
            | Self::PresenceSingleUseFormMismatch { .. }
            | Self::PrivilegedPortRequiresElevatedScope { .. }
            | Self::PortRangeOutsideMemberEnvelope { .. }
            | Self::ExplicitPortSpanExceedsMemberMaximum { .. }
            | Self::UnsupportedFinalityMode { .. }
            | Self::MissingCompensableCompanionForms { .. }
            | Self::MissingCompensableSagaWiring { .. }
            | Self::ExtraneousSagaWiringOnNonProvisionalStage { .. }
            | Self::ResumableStageNotDownstreamOfRefusalStages { .. } => None,
        }
    }
}
