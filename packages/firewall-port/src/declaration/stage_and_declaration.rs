//! Validated [`FirewallStagePlanParams`] and [`FirewallMemberDeclaration`] implementations for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallConsentPolicy, FirewallConsentPolicyNarrowing,
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDeclarationError,
    FirewallFinalityMode, FirewallIdentifier, FirewallInputSlot, FirewallInterfaceScope,
    FirewallMemberDeclaration, FirewallMemberDeclarationConstructorParams,
    FirewallMemberDeclarationReturn, FirewallOperationKind, FirewallOutputInheritanceRule,
    FirewallPortMappingPolicy, FirewallPortRange, FirewallPortSelectionMode,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRefusalPosture,
    FirewallRuleBaseForm, FirewallRuleFormDescriptor, FirewallStageEffectMode,
    FirewallStagePlanParams, FirewallStagePlanParamsConstructorParams,
    FirewallStagePlanParamsReturn, FirewallTransportProtocol, MAX_EXPLICIT_FIREWALL_PORT_SPAN,
};
use super::interface_types::FirewallStageOperationPlan;

impl FirewallStagePlanParams {
    /// Validates operation/effect parity, active consent requirements for `ApplyRule` and `FinalizeRule`, and port-selection span bounds.
    pub fn try_new(
        params: FirewallStagePlanParamsConstructorParams,
    ) -> FirewallStagePlanParamsReturn {
        let operation_matches_effect = match (params.operation_kind, params.effect_mode) {
            (FirewallOperationKind::QueryRule, FirewallStageEffectMode::ReadOnlyInspection)
            | (
                FirewallOperationKind::ApplyRule | FirewallOperationKind::CompensateRule,
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode:
                        FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
                },
            )
            | (
                FirewallOperationKind::FinalizeRule,
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Compensable,
                },
            ) => true,
            (
                FirewallOperationKind::QueryRule,
                FirewallStageEffectMode::IrreversibleMutation { .. },
            )
            | (
                FirewallOperationKind::ApplyRule
                | FirewallOperationKind::CompensateRule
                | FirewallOperationKind::FinalizeRule,
                FirewallStageEffectMode::ReadOnlyInspection,
            )
            | (
                FirewallOperationKind::FinalizeRule,
                FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                },
            ) => false,
        };
        if !operation_matches_effect {
            return Err(
                FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                    operation: params.operation_kind,
                    effect_mode: params.effect_mode,
                },
            );
        }
        let operation_plan = match params.operation_kind {
            FirewallOperationKind::ApplyRule => match params.consent_policy.into_narrowing() {
                FirewallConsentPolicyNarrowing::Active(consent_policy) => {
                    FirewallStageOperationPlan::Apply { consent_policy }
                }
                FirewallConsentPolicyNarrowing::Disabled => {
                    return Err(
                        FirewallDeclarationError::DisabledConsentPolicyForbidsMutation {
                            operation: FirewallOperationKind::ApplyRule,
                        },
                    );
                }
            },
            FirewallOperationKind::QueryRule => FirewallStageOperationPlan::Query {
                consent_policy: params.consent_policy,
            },
            FirewallOperationKind::CompensateRule => FirewallStageOperationPlan::Compensate {
                consent_policy: params.consent_policy,
            },
            FirewallOperationKind::FinalizeRule => match params.consent_policy.into_narrowing() {
                FirewallConsentPolicyNarrowing::Active(consent_policy) => {
                    FirewallStageOperationPlan::Finalize { consent_policy }
                }
                FirewallConsentPolicyNarrowing::Disabled => {
                    return Err(
                        FirewallDeclarationError::DisabledConsentPolicyForbidsMutation {
                            operation: FirewallOperationKind::FinalizeRule,
                        },
                    );
                }
            },
        };
        params.port_range.validate_for_selection_mode(
            params.port_selection_mode,
            MAX_EXPLICIT_FIREWALL_PORT_SPAN,
        )?;
        Ok(Self {
            operation_plan,
            effect_mode: params.effect_mode,
            protocol: params.protocol,
            port_selection_mode: params.port_selection_mode,
            port_range: params.port_range,
            interface_scope: params.interface_scope,
            port_mapping: params.port_mapping,
            privilege_scope: params.privilege_scope,
        })
    }

    /// Returns the planned [`FirewallOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> FirewallOperationKind {
        match self.operation_plan {
            FirewallStageOperationPlan::Apply { .. } => FirewallOperationKind::ApplyRule,
            FirewallStageOperationPlan::Query { .. } => FirewallOperationKind::QueryRule,
            FirewallStageOperationPlan::Compensate { .. } => FirewallOperationKind::CompensateRule,
            FirewallStageOperationPlan::Finalize { .. } => FirewallOperationKind::FinalizeRule,
        }
    }

    /// Returns the planned [`FirewallStageEffectMode`].
    #[must_use]
    pub const fn effect_mode(self) -> FirewallStageEffectMode {
        self.effect_mode
    }

    /// Returns the planned [`FirewallTransportProtocol`].
    #[must_use]
    pub const fn protocol(self) -> FirewallTransportProtocol {
        self.protocol
    }

    /// Returns the planned [`FirewallPortSelectionMode`].
    #[must_use]
    pub const fn port_selection_mode(self) -> FirewallPortSelectionMode {
        self.port_selection_mode
    }

    /// Returns the planned [`FirewallPortRange`].
    #[must_use]
    pub const fn port_range(self) -> FirewallPortRange {
        self.port_range
    }

    /// Returns the planned [`FirewallInterfaceScope`].
    #[must_use]
    pub const fn interface_scope(self) -> FirewallInterfaceScope {
        self.interface_scope
    }

    /// Returns the planned [`FirewallPortMappingPolicy`].
    #[must_use]
    pub const fn port_mapping(self) -> FirewallPortMappingPolicy {
        self.port_mapping
    }

    /// Returns the planned [`FirewallConsentPolicy`].
    #[must_use]
    pub const fn consent_policy(self) -> FirewallConsentPolicy {
        match self.operation_plan {
            FirewallStageOperationPlan::Apply { consent_policy }
            | FirewallStageOperationPlan::Finalize { consent_policy } => {
                consent_policy.into_consent_policy()
            }
            FirewallStageOperationPlan::Query { consent_policy }
            | FirewallStageOperationPlan::Compensate { consent_policy } => consent_policy,
        }
    }

    /// Returns the planned [`FirewallPrivilegeScope`].
    #[must_use]
    pub const fn privilege_scope(self) -> FirewallPrivilegeScope {
        self.privilege_scope
    }

    /// Deterministically projects the exact [`FirewallRuleFormDescriptor`] for `(platform, principal_form)` without runtime payload inspection.
    #[must_use]
    pub const fn expected_rule_form(
        self,
        platform: FirewallIdentifier,
        principal_form: PrincipalIdFormDescriptor,
    ) -> FirewallRuleFormDescriptor {
        let base = FirewallRuleBaseForm {
            platform,
            protocol: self.protocol,
            port_selection_mode: self.port_selection_mode,
            interface_scope: self.interface_scope,
            port_mapping: self.port_mapping,
            privilege_scope: self.privilege_scope,
            principal_form,
        };
        match self.operation_plan {
            FirewallStageOperationPlan::Apply { consent_policy } => {
                FirewallRuleFormDescriptor::ApplyConsentedRule {
                    base,
                    consent_policy,
                }
            }
            FirewallStageOperationPlan::Query { consent_policy } => {
                FirewallRuleFormDescriptor::QueryRuleState {
                    base,
                    consent_policy,
                }
            }
            FirewallStageOperationPlan::Compensate { consent_policy } => {
                FirewallRuleFormDescriptor::CompensateRule {
                    base,
                    consent_policy,
                }
            }
            FirewallStageOperationPlan::Finalize { consent_policy } => {
                FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                    base,
                    consent_policy,
                }
            }
        }
    }
}

impl FirewallMemberDeclaration {
    /// Validates slot forms, cross-slot relations, platform parity, explicit port ceilings, finality/refusal posture consistency, and crash-repetition coverage.
    pub fn try_new(
        params: FirewallMemberDeclarationConstructorParams,
    ) -> FirewallMemberDeclarationReturn {
        if params.accepted_rule_forms.is_empty() {
            return Err(FirewallDeclarationError::EmptyAcceptedSlotForms {
                slot: FirewallInputSlot::RuleSpec,
            });
        }
        if params.accepted_presence_forms.is_empty() {
            return Err(FirewallDeclarationError::EmptyAcceptedSlotForms {
                slot: FirewallInputSlot::PresenceAuthorization,
            });
        }
        let mandatory_relation =
            FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence;
        if !params
            .required_cross_slot_relations
            .contains(&mandatory_relation)
        {
            return Err(
                FirewallDeclarationError::MissingMandatoryCrossSlotRelation {
                    relation: mandatory_relation,
                },
            );
        }
        for &rule_form in &params.accepted_rule_forms {
            let offending_platform = rule_form.base().platform;
            if offending_platform != params.identifier {
                return Err(FirewallDeclarationError::DeclaredRuleFormPlatformMismatch {
                    declared_identifier: params.identifier,
                    offending_platform,
                });
            }
        }
        for &rule_form in &params.accepted_rule_forms {
            let has_match = params
                .accepted_presence_forms
                .iter()
                .any(|&presence_form| mandatory_relation.is_satisfied_by(rule_form, presence_form));
            if !has_match {
                return Err(
                    FirewallDeclarationError::UnsatisfiableDeclaredCrossSlotForms {
                        operation: rule_form.operation_kind(),
                    },
                );
            }
        }
        let envelope_port_count = params.admitted_port_envelope.port_count();
        if params.max_explicit_range_ports == 0
            || params.max_explicit_range_ports > MAX_EXPLICIT_FIREWALL_PORT_SPAN
            || params.max_explicit_range_ports > envelope_port_count
        {
            return Err(FirewallDeclarationError::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports: params.max_explicit_range_ports,
                envelope_port_count,
            });
        }
        if params.supported_finality_modes.is_empty() {
            return Err(FirewallDeclarationError::EmptySupportedFinalityModes);
        }
        let declares_finalizer = params
            .accepted_rule_forms
            .iter()
            .any(|rule_form| rule_form.operation_kind() == FirewallOperationKind::FinalizeRule);
        if declares_finalizer
            && !params
                .supported_finality_modes
                .contains(&FirewallFinalityMode::Compensable)
        {
            return Err(FirewallDeclarationError::FinalizerFormRequiresCompensableFinality);
        }
        if params.refusal_posture.refusal_can_follow_effect()
            && !(params.supported_finality_modes.len() == 1
                && params
                    .supported_finality_modes
                    .contains(&FirewallFinalityMode::Compensable))
        {
            return Err(
                FirewallDeclarationError::PostEffectRefusalRequiresStrictlyCompensableFinality,
            );
        }
        let declares_mutation = params
            .accepted_rule_forms
            .iter()
            .any(|rule_form| rule_form.performs_irreversible_effect());
        if declares_mutation
            && !params
                .supported_crash_repetitions
                .contains(&FirewallCrashRepetitionBehavior::LeaseFencedIdempotent)
        {
            return Err(FirewallDeclarationError::MissingRequiredCrashRepetition {
                required: FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
            });
        }
        let declares_query = params
            .accepted_rule_forms
            .iter()
            .any(|rule_form| !rule_form.performs_irreversible_effect());
        if declares_query
            && !params
                .supported_crash_repetitions
                .contains(&FirewallCrashRepetitionBehavior::ReadOnlySafeReplay)
        {
            return Err(FirewallDeclarationError::MissingRequiredCrashRepetition {
                required: FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
            });
        }
        Ok(Self {
            identifier: params.identifier,
            accepted_rule_forms: params.accepted_rule_forms,
            accepted_presence_forms: params.accepted_presence_forms,
            required_cross_slot_relations: params.required_cross_slot_relations,
            admitted_port_envelope: params.admitted_port_envelope,
            max_explicit_range_ports: params.max_explicit_range_ports,
            supported_finality_modes: params.supported_finality_modes,
            supported_crash_repetitions: params.supported_crash_repetitions,
            refusal_posture: params.refusal_posture,
        })
    }

    /// Returns the declared host firewall adapter member identifier.
    #[must_use]
    pub const fn identifier(&self) -> FirewallIdentifier {
        self.identifier
    }

    /// Borrows the ordered set of accepted [`FirewallRuleFormDescriptor`] entries.
    #[must_use]
    pub const fn accepted_rule_forms(&self) -> &BTreeSet<FirewallRuleFormDescriptor> {
        &self.accepted_rule_forms
    }

    /// Borrows the ordered set of accepted [`FirewallPresenceSlotFormDescriptor`] entries.
    #[must_use]
    pub const fn accepted_presence_forms(&self) -> &BTreeSet<FirewallPresenceSlotFormDescriptor> {
        &self.accepted_presence_forms
    }

    /// Borrows the ordered set of required [`FirewallCrossSlotRelation`] entries.
    #[must_use]
    pub const fn required_cross_slot_relations(&self) -> &BTreeSet<FirewallCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Returns the admitted host listening-port envelope.
    #[must_use]
    pub const fn admitted_port_envelope(&self) -> FirewallPortRange {
        self.admitted_port_envelope
    }

    /// Returns the maximum explicit multi-port range span admitted by this member.
    #[must_use]
    pub const fn max_explicit_range_ports(&self) -> u16 {
        self.max_explicit_range_ports
    }

    /// Borrows the ordered set of supported [`FirewallFinalityMode`] entries.
    #[must_use]
    pub const fn supported_finality_modes(&self) -> &BTreeSet<FirewallFinalityMode> {
        &self.supported_finality_modes
    }

    /// Borrows the ordered set of supported [`FirewallCrashRepetitionBehavior`] entries.
    #[must_use]
    pub const fn supported_crash_repetitions(&self) -> &BTreeSet<FirewallCrashRepetitionBehavior> {
        &self.supported_crash_repetitions
    }

    /// Returns the declared [`FirewallRefusalPosture`].
    #[must_use]
    pub const fn refusal_posture(&self) -> FirewallRefusalPosture {
        self.refusal_posture
    }

    /// Reports the count of inner family selections owned by host firewall adapters (`0`).
    #[must_use]
    pub const fn inner_family_selection_count(&self) -> usize {
        0
    }

    /// Returns the static table of all eight output-form inheritance rules.
    #[must_use]
    pub const fn output_inheritance_rules(&self) -> &'static [FirewallOutputInheritanceRule] {
        &FIREWALL_OUTPUT_INHERITANCE_RULES
    }
}
