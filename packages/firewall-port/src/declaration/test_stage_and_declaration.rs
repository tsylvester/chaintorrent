//! Unit tests for FirewallStagePlanParams and FirewallMemberDeclaration validation and projections.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallCrashRepetitionBehavior, FirewallCrossSlotRelation, FirewallDeclarationError,
    FirewallFinalityMode, FirewallIdentifier, FirewallInputSlot, FirewallInterfaceScope,
    FirewallMemberDeclaration, FirewallOperationKind, FirewallPortMappingPolicy,
    FirewallPortSelectionMode, FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope,
    FirewallRefusalPosture, FirewallRuleBaseForm, FirewallRuleFormDescriptor,
    FirewallStageEffectMode, FirewallStagePlanParams, FirewallTransportProtocol,
    MAX_EXPLICIT_FIREWALL_PORT_SPAN,
};
use super::mock::{
    FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallPortRangeConstructorParamsOverrides, FirewallRuleBaseFormOverrides,
    FirewallStagePlanParamsConstructorParamsOverrides,
    build_firewall_member_declaration_constructor_params, build_firewall_port_range,
    build_firewall_rule_base_form, build_firewall_stage_plan_params_constructor_params,
};

/// Covers: SI-19, ST-06, BRANCH-STAGE-PLAN-PARAMS-EFFECT-MODE-MISMATCH, BRANCH-STAGE-PLAN-PARAMS-DISABLED-CONSENT-MUTATION, BRANCH-STAGE-PLAN-PARAMS-PORT-SELECTION-MISMATCH, BRANCH-STAGE-PLAN-PARAMS-VALID-AND-EXPECTED-FORM
/// Contract: FirewallStagePlanParams::try_new refuses incompatible operation/effect pairs, Disabled consent on ApplyRule or FinalizeRule, and mismatched port-selection spans; valid plans expose all getters and total expected_rule_form projection across all four operations.
/// Arrange: invalid effect-mode, disabled-consent, and port-selection parameter bundles plus valid plans for ApplyRule, QueryRule (Disabled), CompensateRule (Disabled), and FinalizeRule.
/// Act: invoke FirewallStagePlanParams::try_new on every bundle and invoke getters and expected_rule_form on every valid plan.
/// Assert: invalid plans return exact FirewallDeclarationError variants; valid plans return exact getters and exact FirewallRuleFormDescriptor variants.
#[test]
fn stage_plan_params_validates_invariants_and_projects_expected_rule_forms() {
    // Arrange
    let bad_query_effect = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::QueryRule),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Resumable,
            }),
            ..Default::default()
        },
    );
    let bad_finalize_resumable = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::FinalizeRule),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Resumable,
            }),
            ..Default::default()
        },
    );
    let bad_apply_disabled = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::ApplyRule),
            consent_policy: Some(FirewallConsentPolicy::Disabled),
            ..Default::default()
        },
    );
    let bad_finalize_disabled = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::FinalizeRule),
            consent_policy: Some(FirewallConsentPolicy::Disabled),
            ..Default::default()
        },
    );
    let bad_port_span = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides {
            port_selection_mode: Some(FirewallPortSelectionMode::ExplicitPort),
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(6_881),
                    end_port: Some(6_885),
                },
            )),
            ..Default::default()
        },
    );
    let apply_params = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides::default(),
    );
    let query_params = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::QueryRule),
            effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
            consent_policy: Some(FirewallConsentPolicy::Disabled),
            ..Default::default()
        },
    );
    let comp_params = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::CompensateRule),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Resumable,
            }),
            consent_policy: Some(FirewallConsentPolicy::Disabled),
            ..Default::default()
        },
    );
    let finalize_params = build_firewall_stage_plan_params_constructor_params(
        FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::FinalizeRule),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            }),
            consent_policy: Some(FirewallConsentPolicy::PreConsented),
            ..Default::default()
        },
    );

    // Act
    let err_query_effect = FirewallStagePlanParams::try_new(bad_query_effect);
    let err_finalize_resumable = FirewallStagePlanParams::try_new(bad_finalize_resumable);
    let err_apply_disabled = FirewallStagePlanParams::try_new(bad_apply_disabled);
    let err_finalize_disabled = FirewallStagePlanParams::try_new(bad_finalize_disabled);
    let err_port_span = FirewallStagePlanParams::try_new(bad_port_span);
    let apply_plan = FirewallStagePlanParams::try_new(apply_params).expect("valid apply plan");
    let query_plan = FirewallStagePlanParams::try_new(query_params).expect("valid query plan");
    let comp_plan = FirewallStagePlanParams::try_new(comp_params).expect("valid compensate plan");
    let finalize_plan =
        FirewallStagePlanParams::try_new(finalize_params).expect("valid finalize plan");

    let expected_base = FirewallRuleBaseForm {
        platform: FirewallIdentifier::Macos,
        protocol: FirewallTransportProtocol::TcpAndUdp,
        port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping: FirewallPortMappingPolicy::On,
        privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };

    // Assert
    assert_eq!(
        err_query_effect,
        Err(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::QueryRule,
                effect_mode: FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                },
            }
        )
    );
    assert_eq!(
        err_finalize_resumable,
        Err(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::FinalizeRule,
                effect_mode: FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                },
            }
        )
    );
    assert_eq!(
        err_apply_disabled,
        Err(
            FirewallDeclarationError::DisabledConsentPolicyForbidsMutation {
                operation: FirewallOperationKind::ApplyRule,
            }
        )
    );
    assert_eq!(
        err_finalize_disabled,
        Err(
            FirewallDeclarationError::DisabledConsentPolicyForbidsMutation {
                operation: FirewallOperationKind::FinalizeRule,
            }
        )
    );
    assert_eq!(
        err_port_span,
        Err(
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::ExplicitPort,
                port_count: 5,
                max_explicit_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
            }
        )
    );
    assert_eq!(
        apply_plan.operation_kind(),
        FirewallOperationKind::ApplyRule
    );
    assert_eq!(
        apply_plan.effect_mode(),
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        }
    );
    assert_eq!(apply_plan.protocol(), FirewallTransportProtocol::TcpAndUdp);
    assert_eq!(
        apply_plan.port_selection_mode(),
        FirewallPortSelectionMode::ExplicitPort
    );
    assert_eq!(apply_plan.port_range(), apply_params.port_range);
    assert_eq!(apply_plan.interface_scope(), FirewallInterfaceScope::All);
    assert_eq!(apply_plan.port_mapping(), FirewallPortMappingPolicy::On);
    assert_eq!(apply_plan.consent_policy(), FirewallConsentPolicy::Prompt);
    assert_eq!(
        apply_plan.privilege_scope(),
        FirewallPrivilegeScope::UnprivilegedApplicationPrompt
    );
    assert_eq!(
        apply_plan.expected_rule_form(
            FirewallIdentifier::Macos,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
        FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: expected_base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }
    );
    assert_eq!(
        query_plan.expected_rule_form(
            FirewallIdentifier::Macos,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
        FirewallRuleFormDescriptor::QueryRuleState {
            base: expected_base,
            consent_policy: FirewallConsentPolicy::Disabled,
        }
    );
    assert_eq!(
        comp_plan.expected_rule_form(
            FirewallIdentifier::Macos,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
        FirewallRuleFormDescriptor::CompensateRule {
            base: expected_base,
            consent_policy: FirewallConsentPolicy::Disabled,
        }
    );
    assert_eq!(
        finalize_plan.expected_rule_form(
            FirewallIdentifier::Macos,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
        FirewallRuleFormDescriptor::FinalizeProvisionalRule {
            base: expected_base,
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
        }
    );
} // stage_plan_params_validates_invariants_and_projects_expected_rule_forms

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-EMPTY-SLOT-FORMS, BRANCH-DECLARATION-MISSING-CROSS-SLOT-RELATION, BRANCH-DECLARATION-PLATFORM-MISMATCH, BRANCH-DECLARATION-UNSATISFIABLE-CROSS-SLOT-FORMS
/// Contract: FirewallMemberDeclaration::try_new refuses empty rule/presence slot sets, omitted mandatory cross-slot relation, rule forms targeting another platform, and rule forms lacking a satisfying presence form.
/// Arrange: five invalid FirewallMemberDeclarationConstructorParams covering empty rule forms, empty presence forms, empty cross-slot relations, Windows rule form under Linux member, and mutating rule form with only AbsentForReadOnlyQuery presence form.
/// Act: invoke FirewallMemberDeclaration::try_new on each bundle.
/// Assert: every call returns its exact expected FirewallDeclarationError variant.
#[test]
fn member_declaration_refuses_slot_cross_slot_platform_and_satisfiability_defects() {
    // Arrange
    let empty_rules = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            accepted_rule_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_presence = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            accepted_presence_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let missing_relation = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            required_cross_slot_relations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let wrong_platform_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Windows),
        ..Default::default()
    });
    let wrong_platform = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            accepted_rule_forms: Some(BTreeSet::from([
                FirewallRuleFormDescriptor::ApplyConsentedRule {
                    base: wrong_platform_base,
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                },
            ])),
            ..Default::default()
        },
    );
    let unsatisfiable_presence = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            accepted_presence_forms: Some(BTreeSet::from([
                FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
            ])),
            ..Default::default()
        },
    );

    // Act
    let empty_rules_res = FirewallMemberDeclaration::try_new(empty_rules);
    let empty_presence_res = FirewallMemberDeclaration::try_new(empty_presence);
    let missing_relation_res = FirewallMemberDeclaration::try_new(missing_relation);
    let wrong_platform_res = FirewallMemberDeclaration::try_new(wrong_platform);
    let unsatisfiable_presence_res = FirewallMemberDeclaration::try_new(unsatisfiable_presence);

    // Assert
    assert_eq!(
        empty_rules_res,
        Err(FirewallDeclarationError::EmptyAcceptedSlotForms {
            slot: FirewallInputSlot::RuleSpec,
        })
    );
    assert_eq!(
        empty_presence_res,
        Err(FirewallDeclarationError::EmptyAcceptedSlotForms {
            slot: FirewallInputSlot::PresenceAuthorization,
        })
    );
    assert_eq!(
        missing_relation_res,
        Err(
            FirewallDeclarationError::MissingMandatoryCrossSlotRelation {
                relation: FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
            }
        )
    );
    assert_eq!(
        wrong_platform_res,
        Err(FirewallDeclarationError::DeclaredRuleFormPlatformMismatch {
            declared_identifier: FirewallIdentifier::Linux,
            offending_platform: FirewallIdentifier::Windows,
        })
    );
    assert_eq!(
        unsatisfiable_presence_res,
        Err(
            FirewallDeclarationError::UnsatisfiableDeclaredCrossSlotForms {
                operation: FirewallOperationKind::ApplyRule,
            }
        )
    );
} // member_declaration_refuses_slot_cross_slot_platform_and_satisfiability_defects

/// Covers: SI-19, ST-06, BRANCH-DECLARATION-INVALID-MAX-EXPLICIT-SPAN, BRANCH-DECLARATION-FINALITY-OR-POSTURE-INVALID, BRANCH-DECLARATION-MISSING-CRASH-REPETITION, BRANCH-DECLARATION-VALID
/// Contract: FirewallMemberDeclaration::try_new enforces explicit range port ceilings, finality and refusal posture consistency, and crash-repetition coverage, and constructs valid declarations reporting 0 inner family selections and all 8 FIREWALL_OUTPUT_INHERITANCE_RULES.
/// Arrange: invalid port ceilings (0, 65, >envelope), invalid finality/posture combinations (empty finality, FinalizeProvisionalRule without Compensable, RefusalMayFollowProvisionalEffect with Resumable), missing crash repetitions (missing LeaseFencedIdempotent and missing ReadOnlySafeReplay), and a valid Compensable post-provisional declaration.
/// Act: invoke FirewallMemberDeclaration::try_new on every bundle and inspect every getter on the valid declaration.
/// Assert: every invalid bundle returns its exact FirewallDeclarationError and the valid declaration exposes all fields, inner_family_selection_count() == 0, and output_inheritance_rules() == &FIREWALL_OUTPUT_INHERITANCE_RULES.
#[test]
fn member_declaration_enforces_port_ceiling_finality_posture_crash_repetition_and_admits_valid() {
    // Arrange
    let small_envelope = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881),
        end_port: Some(6_884),
    });
    let zero_span = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            max_explicit_range_ports: Some(0),
            ..Default::default()
        },
    );
    let over_cap_span = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            max_explicit_range_ports: Some(MAX_EXPLICIT_FIREWALL_PORT_SPAN.saturating_add(1)),
            ..Default::default()
        },
    );
    let over_env_span = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            admitted_port_envelope: Some(small_envelope),
            max_explicit_range_ports: Some(5),
            ..Default::default()
        },
    );
    let empty_finality = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            supported_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let finalizer_without_compensable = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            supported_finality_modes: Some(BTreeSet::from([FirewallFinalityMode::Resumable])),
            ..Default::default()
        },
    );
    let post_effect_with_both_finalities = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            refusal_posture: Some(FirewallRefusalPosture::RefusalMayFollowProvisionalEffect),
            supported_finality_modes: Some(BTreeSet::from([
                FirewallFinalityMode::Compensable,
                FirewallFinalityMode::Resumable,
            ])),
            ..Default::default()
        },
    );
    let missing_lease_fenced = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            supported_crash_repetitions: Some(BTreeSet::from([
                FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
            ])),
            ..Default::default()
        },
    );
    let missing_read_only_replay = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            supported_crash_repetitions: Some(BTreeSet::from([
                FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
            ])),
            ..Default::default()
        },
    );
    let valid_params = build_firewall_member_declaration_constructor_params(
        FirewallMemberDeclarationConstructorParamsOverrides {
            refusal_posture: Some(FirewallRefusalPosture::RefusalMayFollowProvisionalEffect),
            supported_finality_modes: Some(BTreeSet::from([FirewallFinalityMode::Compensable])),
            ..Default::default()
        },
    );
    let expected_identifier = valid_params.identifier;
    let expected_rules = valid_params.accepted_rule_forms.clone();
    let expected_presence = valid_params.accepted_presence_forms.clone();
    let expected_relations = valid_params.required_cross_slot_relations.clone();
    let expected_envelope = valid_params.admitted_port_envelope;
    let expected_max_span = valid_params.max_explicit_range_ports;
    let expected_finalities = valid_params.supported_finality_modes.clone();
    let expected_repetitions = valid_params.supported_crash_repetitions.clone();
    let expected_posture = valid_params.refusal_posture;

    // Act
    let zero_span_err = FirewallMemberDeclaration::try_new(zero_span);
    let over_cap_err = FirewallMemberDeclaration::try_new(over_cap_span);
    let over_env_err = FirewallMemberDeclaration::try_new(over_env_span);
    let empty_fin_err = FirewallMemberDeclaration::try_new(empty_finality);
    let fin_comp_err = FirewallMemberDeclaration::try_new(finalizer_without_compensable);
    let post_eff_err = FirewallMemberDeclaration::try_new(post_effect_with_both_finalities);
    let lease_err = FirewallMemberDeclaration::try_new(missing_lease_fenced);
    let replay_err = FirewallMemberDeclaration::try_new(missing_read_only_replay);
    let declaration =
        FirewallMemberDeclaration::try_new(valid_params).expect("valid member declaration");

    // Assert
    assert_eq!(
        zero_span_err,
        Err(FirewallDeclarationError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: 0,
            envelope_port_count: expected_envelope.port_count(),
        })
    );
    assert_eq!(
        over_cap_err,
        Err(FirewallDeclarationError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: MAX_EXPLICIT_FIREWALL_PORT_SPAN.saturating_add(1),
            envelope_port_count: expected_envelope.port_count(),
        })
    );
    assert_eq!(
        over_env_err,
        Err(FirewallDeclarationError::InvalidMaxExplicitRangePorts {
            max_explicit_range_ports: 5,
            envelope_port_count: 4,
        })
    );
    assert_eq!(
        empty_fin_err,
        Err(FirewallDeclarationError::EmptySupportedFinalityModes)
    );
    assert_eq!(
        fin_comp_err,
        Err(FirewallDeclarationError::FinalizerFormRequiresCompensableFinality)
    );
    assert_eq!(
        post_eff_err,
        Err(FirewallDeclarationError::PostEffectRefusalRequiresStrictlyCompensableFinality)
    );
    assert_eq!(
        lease_err,
        Err(FirewallDeclarationError::MissingRequiredCrashRepetition {
            required: FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
        })
    );
    assert_eq!(
        replay_err,
        Err(FirewallDeclarationError::MissingRequiredCrashRepetition {
            required: FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
        })
    );
    assert_eq!(declaration.identifier(), expected_identifier);
    assert_eq!(declaration.accepted_rule_forms(), &expected_rules);
    assert_eq!(declaration.accepted_presence_forms(), &expected_presence);
    assert_eq!(
        declaration.required_cross_slot_relations(),
        &expected_relations
    );
    assert_eq!(declaration.admitted_port_envelope(), expected_envelope);
    assert_eq!(declaration.max_explicit_range_ports(), expected_max_span);
    assert_eq!(declaration.supported_finality_modes(), &expected_finalities);
    assert_eq!(
        declaration.supported_crash_repetitions(),
        &expected_repetitions
    );
    assert_eq!(declaration.refusal_posture(), expected_posture);
    assert_eq!(declaration.inner_family_selection_count(), 0);
    assert_eq!(
        declaration.output_inheritance_rules(),
        &FIREWALL_OUTPUT_INHERITANCE_RULES
    );
} // member_declaration_enforces_port_ceiling_finality_posture_crash_repetition_and_admits_valid
