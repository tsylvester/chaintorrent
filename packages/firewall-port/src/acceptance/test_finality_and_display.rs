//! Unit tests proving finality-mode, companion-form, pre-run fold saga wiring, and `Resumable` placement refusal branches for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallFinalityMode, FirewallIdentifier,
    FirewallInputFormsOverrides, FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallOperationKind, FirewallPresenceSlotFormDescriptor, FirewallRuleBaseFormOverrides,
    FirewallRuleFormDescriptor, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_input_forms,
    build_firewall_member_declaration, build_firewall_rule_base_form,
    build_firewall_stage_plan_params,
};

use super::admit_firewall_composition;
use super::interface::{FirewallAcceptanceMode, FirewallCompositionRefusal};
use super::mock::{
    FirewallAcceptanceDepsOverrides, FirewallAcceptanceParamsOverrides,
    FirewallAcceptancePayloadOverrides, FirewallFoldFinalityWiringOverrides,
    build_firewall_acceptance_deps, build_firewall_acceptance_params,
    build_firewall_acceptance_payload, build_firewall_fold_finality_wiring,
};

/// Covers: IC-05, BRANCH-ACCEPT-UNSUPPORTED-FINALITY-MODE, BRANCH-ACCEPT-MISSING-COMPENSABLE-COMPANION-FORMS
/// Contract: admit_firewall_composition refuses unsupported finality modes and refuses Compensable ApplyConsentedRule declarations omitting CompensateRule and/or FinalizeProvisionalRule in both ReceiptCheck and PlanFold.
/// Arrange: table covering unsupported Resumable/Compensable finality modes and all three missing-companion combinations across ReceiptCheck and PlanFold.
/// Act: invoke admit_firewall_composition once per row.
/// Assert: every row returns the exact whole expected UnsupportedFinalityMode or MissingCompensableCompanionForms refusal.
#[test]
fn admit_firewall_composition_refuses_unsupported_finality_and_missing_companions() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let default_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let apply_rule = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base: default_base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let compensate_rule = FirewallRuleFormDescriptor::CompensateRule {
        base: default_base,
        consent_policy: FirewallConsentPolicy::Prompt,
    };
    let finalize_rule = FirewallRuleFormDescriptor::FinalizeProvisionalRule {
        base: default_base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };

    let cases = [
        (
            "BRANCH-ACCEPT-UNSUPPORTED-FINALITY-MODE: resumable_on_compensable_only",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        supported_finality_modes: Some(BTreeSet::from([
                            FirewallFinalityMode::Compensable,
                        ])),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                            finality_mode: FirewallFinalityMode::Resumable,
                        }),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FirewallCompositionRefusal::UnsupportedFinalityMode {
                identifier: FirewallIdentifier::Linux,
                requested_finality: FirewallFinalityMode::Resumable,
            },
        ),
        (
            "BRANCH-ACCEPT-UNSUPPORTED-FINALITY-MODE: compensable_on_resumable_only",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([apply_rule, compensate_rule])),
                        supported_finality_modes: Some(BTreeSet::from([
                            FirewallFinalityMode::Resumable,
                        ])),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FirewallCompositionRefusal::UnsupportedFinalityMode {
                identifier: FirewallIdentifier::Linux,
                requested_finality: FirewallFinalityMode::Compensable,
            },
        ),
        (
            "BRANCH-ACCEPT-MISSING-COMPENSABLE-COMPANION-FORMS: missing_compensate_plan_fold",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([apply_rule, finalize_rule])),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            FirewallCompositionRefusal::MissingCompensableCompanionForms {
                identifier: FirewallIdentifier::Linux,
                missing_compensate_form: true,
                missing_finalize_form: false,
            },
        ),
        (
            "BRANCH-ACCEPT-MISSING-COMPENSABLE-COMPANION-FORMS: missing_finalize_receipt_check",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([apply_rule, compensate_rule])),
                        ..Default::default()
                    },
                )),
                check_mode: Some(FirewallAcceptanceMode::ReceiptCheck),
                ..Default::default()
            }),
            FirewallCompositionRefusal::MissingCompensableCompanionForms {
                identifier: FirewallIdentifier::Linux,
                missing_compensate_form: false,
                missing_finalize_form: true,
            },
        ),
        (
            "BRANCH-ACCEPT-MISSING-COMPENSABLE-COMPANION-FORMS: missing_both_receipt_check",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([apply_rule])),
                        ..Default::default()
                    },
                )),
                check_mode: Some(FirewallAcceptanceMode::ReceiptCheck),
                ..Default::default()
            }),
            FirewallCompositionRefusal::MissingCompensableCompanionForms {
                identifier: FirewallIdentifier::Linux,
                missing_compensate_form: true,
                missing_finalize_form: true,
            },
        ),
    ];

    for (case_name, params, expected) in cases {
        let payload =
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default());

        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected), "case {case_name}");
    }
} // admit_firewall_composition_refuses_unsupported_finality_and_missing_companions

/// Covers: IC-05, BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING, BRANCH-ACCEPT-EXTRANEOUS-SAGA-WIRING, BRANCH-ACCEPT-RESUMABLE-NOT-DOWNSTREAM-OF-REFUSAL-STAGES
/// Contract: during PlanFold, admit_firewall_composition requires compensation and finalizer wiring exclusively on Compensable ApplyRule, refuses extraneous wiring on every other stage, and requires Resumable stages to sit strictly downstream of refusal stages.
/// Arrange: table covering missing saga wiring combinations, extraneous wiring across QueryRule/Resumable ApplyRule/CompensateRule/FinalizeRule, and Resumable stages not strictly downstream of refusal stages.
/// Act: invoke admit_firewall_composition once per row.
/// Assert: every row returns the exact whole expected finality-wiring refusal variant.
#[test]
fn admit_firewall_composition_refuses_fold_saga_wiring_and_resumable_placement_violations() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let default_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING: missing_compensation",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(false),
                        finalizer_wired: Some(true),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::MissingCompensableSagaWiring {
                compensation_wired: false,
                finalizer_wired: true,
            },
        ),
        (
            "BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING: missing_finalizer",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(true),
                        finalizer_wired: Some(false),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::MissingCompensableSagaWiring {
                compensation_wired: true,
                finalizer_wired: false,
            },
        ),
        (
            "BRANCH-ACCEPT-MISSING-COMPENSABLE-SAGA-WIRING: missing_both",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(false),
                        finalizer_wired: Some(false),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::MissingCompensableSagaWiring {
                compensation_wired: false,
                finalizer_wired: false,
            },
        ),
        (
            "BRANCH-ACCEPT-EXTRANEOUS-SAGA-WIRING: query_rule",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        operation_kind: Some(FirewallOperationKind::QueryRule),
                        effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
                        ..Default::default()
                    },
                )),
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(true),
                        finalizer_wired: Some(false),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::QueryRuleState {
                        base: default_base,
                        consent_policy: FirewallConsentPolicy::Prompt,
                    }),
                    presence_authorization: Some(
                        FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
                    ),
                })),
                presence_single_use_form: Some(None),
                ..Default::default()
            }),
            FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage {
                operation: FirewallOperationKind::QueryRule,
                compensation_wired: true,
                finalizer_wired: false,
            },
        ),
        (
            "BRANCH-ACCEPT-EXTRANEOUS-SAGA-WIRING: resumable_apply_rule",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                            finality_mode: FirewallFinalityMode::Resumable,
                        }),
                        ..Default::default()
                    },
                )),
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(false),
                        finalizer_wired: Some(true),
                        strictly_downstream_of_refusal_stages: Some(true),
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage {
                operation: FirewallOperationKind::ApplyRule,
                compensation_wired: false,
                finalizer_wired: true,
            },
        ),
        (
            "BRANCH-ACCEPT-EXTRANEOUS-SAGA-WIRING: compensate_rule",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        operation_kind: Some(FirewallOperationKind::CompensateRule),
                        ..Default::default()
                    },
                )),
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(true),
                        finalizer_wired: Some(true),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::CompensateRule {
                        base: default_base,
                        consent_policy: FirewallConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage {
                operation: FirewallOperationKind::CompensateRule,
                compensation_wired: true,
                finalizer_wired: true,
            },
        ),
        (
            "BRANCH-ACCEPT-EXTRANEOUS-SAGA-WIRING: finalize_rule",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        operation_kind: Some(FirewallOperationKind::FinalizeRule),
                        ..Default::default()
                    },
                )),
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(false),
                        finalizer_wired: Some(true),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                        base: default_base,
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                execution_scope: Some(Some(ExecutionIdempotencyScopeKind::SagaFinalizer)),
                ..Default::default()
            }),
            FirewallCompositionRefusal::ExtraneousSagaWiringOnNonProvisionalStage {
                operation: FirewallOperationKind::FinalizeRule,
                compensation_wired: false,
                finalizer_wired: true,
            },
        ),
        (
            "BRANCH-ACCEPT-RESUMABLE-NOT-DOWNSTREAM-OF-REFUSAL-STAGES: resumable_apply",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                            finality_mode: FirewallFinalityMode::Resumable,
                        }),
                        ..Default::default()
                    },
                )),
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(false),
                        finalizer_wired: Some(false),
                        strictly_downstream_of_refusal_stages: Some(false),
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages {
                operation: FirewallOperationKind::ApplyRule,
            },
        ),
        (
            "BRANCH-ACCEPT-RESUMABLE-NOT-DOWNSTREAM-OF-REFUSAL-STAGES: resumable_compensate",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        operation_kind: Some(FirewallOperationKind::CompensateRule),
                        effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                            finality_mode: FirewallFinalityMode::Resumable,
                        }),
                        ..Default::default()
                    },
                )),
                check_mode: Some(FirewallAcceptanceMode::PlanFold(
                    build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
                        compensation_wired: Some(false),
                        finalizer_wired: Some(false),
                        strictly_downstream_of_refusal_stages: Some(false),
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::CompensateRule {
                        base: default_base,
                        consent_policy: FirewallConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::ResumableStageNotDownstreamOfRefusalStages {
                operation: FirewallOperationKind::CompensateRule,
            },
        ),
    ];

    for (case_name, params, payload, expected) in cases {
        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected), "case {case_name}");
    }
} // admit_firewall_composition_refuses_fold_saga_wiring_and_resumable_placement_violations
