//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::PeerIpReachability;

use crate::declaration::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallActiveConsentPolicy,
    FirewallCrashRepetitionBehavior, FirewallFinalityMode, FirewallIdentifier, FirewallInputForms,
    FirewallInputFormsOverrides, FirewallMemberDeclaration,
    FirewallMemberDeclarationConstructorParamsOverrides, FirewallOutputFormDescriptor,
    FirewallOutputInheritanceRule, FirewallOutputSlot, FirewallPortRange,
    FirewallPortRangeConstructorParamsOverrides, FirewallPresenceSlotFormDescriptor,
    FirewallRefusalPosture, FirewallRuleBaseFormOverrides, FirewallStageEffectMode,
    FirewallStagePlanParams, FirewallStagePlanParamsConstructorParamsOverrides,
    build_firewall_input_forms, build_firewall_member_declaration, build_firewall_port_range,
    build_firewall_rule_base_form, build_firewall_stage_plan_params,
};

use super::interface::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, FirewallAcceptedForms, FirewallFoldFinalityWiring,
};

/// Unit overrides struct for [`build_firewall_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallAcceptanceDepsOverrides;

/// Builds a valid [`FirewallAcceptanceDeps`] holding zero process-boundary ports.
#[must_use]
pub const fn build_firewall_acceptance_deps(
    _overrides: FirewallAcceptanceDepsOverrides,
) -> FirewallAcceptanceDeps {
    FirewallAcceptanceDeps
}

/// Optional field overrides for [`build_firewall_fold_finality_wiring`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallFoldFinalityWiringOverrides {
    /// Optional replacement `compensation_wired` flag.
    pub compensation_wired: Option<bool>,
    /// Optional replacement `finalizer_wired` flag.
    pub finalizer_wired: Option<bool>,
    /// Optional replacement `strictly_downstream_of_refusal_stages` flag.
    pub strictly_downstream_of_refusal_stages: Option<bool>,
}

/// Builds a valid [`FirewallFoldFinalityWiring`] defaulted for a provisional `Compensable` `ApplyRule` stage.
#[must_use]
pub fn build_firewall_fold_finality_wiring(
    overrides: FirewallFoldFinalityWiringOverrides,
) -> FirewallFoldFinalityWiring {
    FirewallFoldFinalityWiring {
        compensation_wired: overrides.compensation_wired.unwrap_or(true),
        finalizer_wired: overrides.finalizer_wired.unwrap_or(true),
        strictly_downstream_of_refusal_stages: overrides
            .strictly_downstream_of_refusal_stages
            .unwrap_or(false),
    }
}

/// Optional field overrides for [`build_firewall_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallAcceptanceParamsOverrides {
    /// Optional replacement [`FirewallMemberDeclaration`].
    pub declaration: Option<FirewallMemberDeclaration>,
    /// Optional replacement [`FirewallStagePlanParams`].
    pub plan_params: Option<FirewallStagePlanParams>,
    /// Optional replacement [`FirewallAcceptanceMode`].
    pub check_mode: Option<FirewallAcceptanceMode>,
    /// Optional replacement `required_reachability` (`Some(None)` clears it; `Some(Some(r))` narrows it).
    pub required_reachability: Option<Option<PeerIpReachability>>,
}

/// Builds a valid [`FirewallAcceptanceParams`] aligned with [`build_firewall_acceptance_payload`].
#[must_use]
pub fn build_firewall_acceptance_params(
    overrides: FirewallAcceptanceParamsOverrides,
) -> FirewallAcceptanceParams {
    FirewallAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_firewall_stage_plan_params(
                FirewallStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
        check_mode: overrides.check_mode.unwrap_or_else(|| {
            FirewallAcceptanceMode::PlanFold(build_firewall_fold_finality_wiring(
                FirewallFoldFinalityWiringOverrides::default(),
            ))
        }),
        required_reachability: overrides.required_reachability.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_firewall_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallAcceptancePayloadOverrides {
    /// Optional replacement [`FirewallInputForms`].
    pub input_forms: Option<FirewallInputForms>,
    /// Optional replacement `expected_principal_form`.
    pub expected_principal_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional replacement `presence_single_use_form`.
    pub presence_single_use_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `execution_scope`.
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
}

/// Builds a valid [`FirewallAcceptancePayload`] aligned with [`build_firewall_acceptance_params`].
#[must_use]
pub fn build_firewall_acceptance_payload(
    overrides: FirewallAcceptancePayloadOverrides,
) -> FirewallAcceptancePayload {
    FirewallAcceptancePayload {
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_firewall_input_forms(FirewallInputFormsOverrides::default())),
        expected_principal_form: overrides
            .expected_principal_form
            .unwrap_or(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        presence_single_use_form: overrides.presence_single_use_form.unwrap_or(
            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32
                .single_use_form_descriptor(),
        ),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(Some(ExecutionIdempotencyScopeKind::StageExecution)),
    }
}

/// Optional field overrides for [`build_firewall_accepted_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct FirewallAcceptedFormsOverrides {
    /// Optional replacement `member_identifier`.
    pub member_identifier: Option<FirewallIdentifier>,
    /// Optional replacement `output_slot`.
    pub output_slot: Option<FirewallOutputSlot>,
    /// Optional replacement `rule_outcome_form`.
    pub rule_outcome_form: Option<FirewallOutputFormDescriptor>,
    /// Optional replacement `output_inheritance_rules`.
    pub output_inheritance_rules: Option<&'static [FirewallOutputInheritanceRule]>,
    /// Optional replacement `admitted_port_range`.
    pub admitted_port_range: Option<FirewallPortRange>,
    /// Optional replacement `inherited_principal_form`.
    pub inherited_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement `consumed_single_use_presence_form`.
    pub consumed_single_use_presence_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement `admitted_interface_reachabilities`.
    pub admitted_interface_reachabilities: Option<BTreeSet<PeerIpReachability>>,
    /// Optional replacement `admitted_execution_scopes`.
    pub admitted_execution_scopes: Option<BTreeSet<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement `effect_mode`.
    pub effect_mode: Option<FirewallStageEffectMode>,
    /// Optional replacement `crash_repetition_behavior`.
    pub crash_repetition_behavior: Option<FirewallCrashRepetitionBehavior>,
    /// Optional replacement `refusal_posture`.
    pub refusal_posture: Option<FirewallRefusalPosture>,
}

/// Builds a valid [`FirewallAcceptedForms`] matching the default output of [`super::admit_firewall_composition`].
#[must_use]
pub fn build_firewall_accepted_forms(
    overrides: FirewallAcceptedFormsOverrides,
) -> FirewallAcceptedForms {
    FirewallAcceptedForms {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(FirewallIdentifier::Linux),
        output_slot: overrides
            .output_slot
            .unwrap_or(FirewallOutputSlot::RuleOutcome),
        rule_outcome_form: overrides.rule_outcome_form.unwrap_or_else(|| {
            FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            }
        }),
        output_inheritance_rules: overrides
            .output_inheritance_rules
            .unwrap_or(&FIREWALL_OUTPUT_INHERITANCE_RULES),
        admitted_port_range: overrides.admitted_port_range.unwrap_or_else(|| {
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default())
        }),
        inherited_principal_form: overrides
            .inherited_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        consumed_single_use_presence_form: overrides.consumed_single_use_presence_form.unwrap_or(
            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32
                .single_use_form_descriptor(),
        ),
        admitted_interface_reachabilities: overrides
            .admitted_interface_reachabilities
            .unwrap_or_else(|| {
                BTreeSet::from([
                    PeerIpReachability::GlobalUnicast,
                    PeerIpReachability::PrivateOrLan,
                    PeerIpReachability::Loopback,
                ])
            }),
        admitted_execution_scopes: overrides.admitted_execution_scopes.unwrap_or_else(|| {
            BTreeSet::from([
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ])
        }),
        effect_mode: overrides.effect_mode.unwrap_or(
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
        ),
        crash_repetition_behavior: overrides
            .crash_repetition_behavior
            .unwrap_or(FirewallCrashRepetitionBehavior::LeaseFencedIdempotent),
        refusal_posture: overrides
            .refusal_posture
            .unwrap_or(FirewallRefusalPosture::PreEffectRefusalOnly),
    }
}
