//! Unit tests for rule form projections, cross-slot relations, stage effect modes, output form projections, and output form derivation.

use super::interface::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallCrashRepetitionBehavior,
    FirewallCrossSlotRelation, FirewallDeclarationError, FirewallFinalityMode,
    FirewallOperationKind, FirewallOutputFormDescriptor, FirewallPresenceSlotFormDescriptor,
    FirewallRuleAppliedStatus, FirewallRuleFormDescriptor, FirewallStageEffectMode,
};
use super::mock::{
    FirewallInputFormsOverrides, FirewallRuleBaseFormOverrides, build_firewall_input_forms,
    build_firewall_rule_base_form,
};

/// Covers: SI-19, ST-06, BRANCH-RULE-FORM-PROJECTION
/// Contract: FirewallRuleFormDescriptor projects operation_kind, base, widened consent_policy, Option<FirewallActiveConsentPolicy>, and performs_irreversible_effect across all four variants.
/// Arrange: ApplyConsentedRule, QueryRuleState (Disabled), CompensateRule (PreConsented), and FinalizeProvisionalRule over a built FirewallRuleBaseForm.
/// Act: invoke operation_kind, base, consent_policy, active_consent_policy, and performs_irreversible_effect on each variant.
/// Assert: every projection matches the variant's declared operation, base form, consent policy, narrowed active consent, and irreversibility flag.
#[test]
fn rule_form_descriptor_projects_operation_base_consent_and_effect() {
    // Arrange
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let apply = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let query_disabled = FirewallRuleFormDescriptor::QueryRuleState {
        base,
        consent_policy: FirewallConsentPolicy::Disabled,
    };
    let compensate_pre = FirewallRuleFormDescriptor::CompensateRule {
        base,
        consent_policy: FirewallConsentPolicy::PreConsented,
    };
    let finalize = FirewallRuleFormDescriptor::FinalizeProvisionalRule {
        base,
        consent_policy: FirewallActiveConsentPolicy::PreConsented,
    };

    // Act
    let actual = [apply, query_disabled, compensate_pre, finalize].map(|form| {
        (
            form.operation_kind(),
            form.base(),
            form.consent_policy(),
            form.active_consent_policy(),
            form.performs_irreversible_effect(),
        )
    });

    // Assert
    assert_eq!(
        actual,
        [
            (
                FirewallOperationKind::ApplyRule,
                base,
                FirewallConsentPolicy::Prompt,
                Some(FirewallActiveConsentPolicy::Prompt),
                true,
            ),
            (
                FirewallOperationKind::QueryRule,
                base,
                FirewallConsentPolicy::Disabled,
                None,
                false,
            ),
            (
                FirewallOperationKind::CompensateRule,
                base,
                FirewallConsentPolicy::PreConsented,
                Some(FirewallActiveConsentPolicy::PreConsented),
                true,
            ),
            (
                FirewallOperationKind::FinalizeRule,
                base,
                FirewallConsentPolicy::PreConsented,
                Some(FirewallActiveConsentPolicy::PreConsented),
                true,
            ),
        ]
    );
} // rule_form_descriptor_projects_operation_base_consent_and_effect

/// Covers: SI-19, BRANCH-CROSS-SLOT-RELATION-SATISFIED, BRANCH-CROSS-SLOT-RELATION-VIOLATED
/// Contract: MutationRequiresSingleUsePresenceAndQueryForbidsPresence is satisfied when mutations pair with 32/64-byte single-use presence nonces and queries pair with AbsentForReadOnlyQuery, and violated otherwise.
/// Arrange: all four FirewallRuleFormDescriptor variants paired across all three FirewallPresenceSlotFormDescriptor variants via FirewallInputForms.
/// Act: evaluate FirewallCrossSlotRelation::is_satisfied_by and FirewallInputForms::satisfies_cross_slot_relation across every pair.
/// Assert: both methods agree and return true only for mutating+nonce and query+absent pairs.
#[test]
fn cross_slot_relation_enforces_presence_on_mutations_and_absence_on_queries() {
    // Arrange
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let relation =
        FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence;
    let forms = [
        FirewallRuleFormDescriptor::ApplyConsentedRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
        FirewallRuleFormDescriptor::QueryRuleState {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        FirewallRuleFormDescriptor::CompensateRule {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
        FirewallRuleFormDescriptor::FinalizeProvisionalRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
    ];

    // Act
    let direct = forms.map(|rule_form| {
        FirewallPresenceSlotFormDescriptor::ALL
            .map(|presence_form| relation.is_satisfied_by(rule_form, presence_form))
    });
    let bundled = forms.map(|rule_form| {
        FirewallPresenceSlotFormDescriptor::ALL.map(|presence_form| {
            build_firewall_input_forms(FirewallInputFormsOverrides {
                rule_spec: Some(rule_form),
                presence_authorization: Some(presence_form),
            })
            .satisfies_cross_slot_relation(relation)
        })
    });

    // Assert
    let expected = [
        [false, true, true],  // ApplyConsentedRule
        [true, false, false], // QueryRuleState
        [false, true, true],  // CompensateRule
        [false, true, true],  // FinalizeProvisionalRule
    ];
    assert_eq!(direct, expected);
    assert_eq!(bundled, expected);
} // cross_slot_relation_enforces_presence_on_mutations_and_absence_on_queries

/// Covers: SI-19, BRANCH-STAGE-EFFECT-MODE-READ-ONLY, BRANCH-STAGE-EFFECT-MODE-IRREVERSIBLE
/// Contract: FirewallStageEffectMode classifies ReadOnlyInspection with ReadOnlySafeReplay and IrreversibleMutation with its finality mode and LeaseFencedIdempotent.
/// Arrange: ReadOnlyInspection, IrreversibleMutation(Compensable), and IrreversibleMutation(Resumable).
/// Act: evaluate performs_irreversible_effect, finality_mode, and crash_repetition_behavior on all three values.
/// Assert: ReadOnlyInspection returns (false, None, ReadOnlySafeReplay) while both irreversible modes return (true, Some(mode), LeaseFencedIdempotent).
#[test]
fn stage_effect_mode_projects_irreversibility_finality_and_crash_repetition() {
    // Arrange
    let modes = [
        FirewallStageEffectMode::ReadOnlyInspection,
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Compensable,
        },
        FirewallStageEffectMode::IrreversibleMutation {
            finality_mode: FirewallFinalityMode::Resumable,
        },
    ];

    // Act
    let actual = modes.map(|mode| {
        (
            mode.performs_irreversible_effect(),
            mode.finality_mode(),
            mode.crash_repetition_behavior(),
        )
    });

    // Assert
    assert_eq!(
        actual,
        [
            (
                false,
                None,
                FirewallCrashRepetitionBehavior::ReadOnlySafeReplay
            ),
            (
                true,
                Some(FirewallFinalityMode::Compensable),
                FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
            ),
            (
                true,
                Some(FirewallFinalityMode::Resumable),
                FirewallCrashRepetitionBehavior::LeaseFencedIdempotent,
            ),
        ]
    );
} // stage_effect_mode_projects_irreversibility_finality_and_crash_repetition

/// Covers: SI-19, ST-06, BRANCH-OUTPUT-FORM-PROJECTION
/// Contract: FirewallOutputFormDescriptor projects base, widened consent_policy, and expected_applied_status across all four output variants.
/// Arrange: ProvisionalRuleApplied, CommittedRuleActive, ObservedRuleStatus, and CompensatedRuleRemoved over a built FirewallRuleBaseForm.
/// Act: invoke base, consent_policy, and expected_applied_status on each variant.
/// Assert: each variant returns the inherited base, widened consent policy, and Some(Provisional), Some(CommittedActive), None, or Some(CompensatedRemoved).
#[test]
fn output_form_descriptor_projects_base_consent_and_expected_status() {
    // Arrange
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let outputs = [
        FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        },
        FirewallOutputFormDescriptor::CommittedRuleActive {
            base,
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
        },
        FirewallOutputFormDescriptor::ObservedRuleStatus {
            base,
            consent_policy: FirewallConsentPolicy::Disabled,
        },
        FirewallOutputFormDescriptor::CompensatedRuleRemoved {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        },
    ];

    // Act
    let actual = outputs.map(|out| {
        (
            out.base(),
            out.consent_policy(),
            out.expected_applied_status(),
        )
    });

    // Assert
    assert_eq!(
        actual,
        [
            (
                base,
                FirewallConsentPolicy::Prompt,
                Some(FirewallRuleAppliedStatus::Provisional),
            ),
            (
                base,
                FirewallConsentPolicy::PreConsented,
                Some(FirewallRuleAppliedStatus::CommittedActive),
            ),
            (base, FirewallConsentPolicy::Disabled, None),
            (
                base,
                FirewallConsentPolicy::Prompt,
                Some(FirewallRuleAppliedStatus::CompensatedRemoved),
            ),
        ]
    );
} // output_form_descriptor_projects_base_consent_and_expected_status

/// Covers: SI-19, ST-06, BRANCH-DERIVE-OUTPUT-FORM-PROVISIONAL, BRANCH-DERIVE-OUTPUT-FORM-COMMITTED, BRANCH-DERIVE-OUTPUT-FORM-OBSERVED, BRANCH-DERIVE-OUTPUT-FORM-COMPENSATED, BRANCH-DERIVE-OUTPUT-FORM-INCOMPATIBLE
/// Contract: FirewallOutputFormDescriptor::derive_from_rule_form maps valid (rule_form, effect_mode) pairs to their exact output form inheriting base and consent policy, and refuses every incompatible pairing with IncompatibleOperationAndEffectMode.
/// Arrange: all four FirewallRuleFormDescriptor variants paired with ReadOnlyInspection, Compensable, and Resumable effect modes.
/// Act: call FirewallOutputFormDescriptor::derive_from_rule_form on all twelve combinations.
/// Assert: all six valid pairs derive ProvisionalRuleApplied, CommittedRuleActive, ObservedRuleStatus, or CompensatedRuleRemoved, and all six incompatible pairs return Err(IncompatibleOperationAndEffectMode).
#[test]
fn derive_output_form_handles_every_valid_and_incompatible_rule_effect_pair() {
    // Arrange
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let apply = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let query = FirewallRuleFormDescriptor::QueryRuleState {
        base,
        consent_policy: FirewallConsentPolicy::Disabled,
    };
    let compensate = FirewallRuleFormDescriptor::CompensateRule {
        base,
        consent_policy: FirewallConsentPolicy::PreConsented,
    };
    let finalize = FirewallRuleFormDescriptor::FinalizeProvisionalRule {
        base,
        consent_policy: FirewallActiveConsentPolicy::PreConsented,
    };
    let read_only = FirewallStageEffectMode::ReadOnlyInspection;
    let compensable = FirewallStageEffectMode::IrreversibleMutation {
        finality_mode: FirewallFinalityMode::Compensable,
    };
    let resumable = FirewallStageEffectMode::IrreversibleMutation {
        finality_mode: FirewallFinalityMode::Resumable,
    };

    // Act
    let apply_comp = FirewallOutputFormDescriptor::derive_from_rule_form(apply, compensable);
    let apply_res = FirewallOutputFormDescriptor::derive_from_rule_form(apply, resumable);
    let finalize_comp = FirewallOutputFormDescriptor::derive_from_rule_form(finalize, compensable);
    let query_ro = FirewallOutputFormDescriptor::derive_from_rule_form(query, read_only);
    let comp_comp = FirewallOutputFormDescriptor::derive_from_rule_form(compensate, compensable);
    let comp_res = FirewallOutputFormDescriptor::derive_from_rule_form(compensate, resumable);

    let bad_apply_ro = FirewallOutputFormDescriptor::derive_from_rule_form(apply, read_only);
    let bad_query_comp = FirewallOutputFormDescriptor::derive_from_rule_form(query, compensable);
    let bad_query_res = FirewallOutputFormDescriptor::derive_from_rule_form(query, resumable);
    let bad_comp_ro = FirewallOutputFormDescriptor::derive_from_rule_form(compensate, read_only);
    let bad_finalize_ro = FirewallOutputFormDescriptor::derive_from_rule_form(finalize, read_only);
    let bad_finalize_res = FirewallOutputFormDescriptor::derive_from_rule_form(finalize, resumable);

    // Assert
    assert_eq!(
        apply_comp,
        Ok(FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        })
    );
    assert_eq!(
        apply_res,
        Ok(FirewallOutputFormDescriptor::CommittedRuleActive {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        })
    );
    assert_eq!(
        finalize_comp,
        Ok(FirewallOutputFormDescriptor::CommittedRuleActive {
            base,
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
        })
    );
    assert_eq!(
        query_ro,
        Ok(FirewallOutputFormDescriptor::ObservedRuleStatus {
            base,
            consent_policy: FirewallConsentPolicy::Disabled,
        })
    );
    assert_eq!(
        comp_comp,
        Ok(FirewallOutputFormDescriptor::CompensatedRuleRemoved {
            base,
            consent_policy: FirewallConsentPolicy::PreConsented,
        })
    );
    assert_eq!(
        comp_res,
        Ok(FirewallOutputFormDescriptor::CompensatedRuleRemoved {
            base,
            consent_policy: FirewallConsentPolicy::PreConsented,
        })
    );
    assert_eq!(
        bad_apply_ro,
        Err(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::ApplyRule,
                effect_mode: read_only,
            }
        )
    );
    assert_eq!(
        bad_query_comp,
        Err(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::QueryRule,
                effect_mode: compensable,
            }
        )
    );
    assert_eq!(
        bad_query_res,
        Err(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::QueryRule,
                effect_mode: resumable,
            }
        )
    );
    assert_eq!(
        bad_comp_ro,
        Err(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::CompensateRule,
                effect_mode: read_only,
            }
        )
    );
    assert_eq!(
        bad_finalize_ro,
        Err(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::FinalizeRule,
                effect_mode: read_only,
            }
        )
    );
    assert_eq!(
        bad_finalize_res,
        Err(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::FinalizeRule,
                effect_mode: resumable,
            }
        )
    );
} // derive_output_form_handles_every_valid_and_incompatible_rule_effect_pair
