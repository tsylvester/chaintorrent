//! Unit tests proving member slot-form, cross-slot presence, single-use wrapper, and port privilege/envelope/span refusal branches for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallCrossSlotRelation,
    FirewallIdentifier, FirewallInputFormsOverrides,
    FirewallMemberDeclarationConstructorParamsOverrides, FirewallOperationKind,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRuleBaseFormOverrides,
    FirewallRuleFormDescriptor, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, MAX_FIREWALL_PORT, MIN_FIREWALL_PORT,
    MIN_UNPRIVILEGED_FIREWALL_PORT, build_firewall_input_forms, build_firewall_member_declaration,
    build_firewall_port_range, build_firewall_rule_base_form, build_firewall_stage_plan_params,
};

use super::admit_firewall_composition;
use super::interface::FirewallCompositionRefusal;
use super::mock::{
    FirewallAcceptanceDepsOverrides, FirewallAcceptanceParamsOverrides,
    FirewallAcceptancePayloadOverrides, build_firewall_acceptance_deps,
    build_firewall_acceptance_params, build_firewall_acceptance_payload,
};

/// Covers: IC-05, SI-19, BRANCH-ACCEPT-UNACCEPTED-RULE-FORM, BRANCH-ACCEPT-CROSS-SLOT-RELATION-VIOLATION, BRANCH-ACCEPT-UNACCEPTED-PRESENCE-FORM, BRANCH-ACCEPT-SECRET-MATERIAL-ON-PRESENCE-SLOT, BRANCH-ACCEPT-PRESENCE-SINGLE-USE-FORM-MISMATCH
/// Contract: admit_firewall_composition enforces member RuleSpec admission, cross-slot presence invariants ahead of presence-slot membership, member PresenceAuthorization admission, secret exclusion on presence slots, and non-secret SingleUseFormDescriptor parity.
/// Arrange: table of single-defect params/payload pairs targeting each slot, cross-slot, and single-use wrapper refusal branch.
/// Act: invoke admit_firewall_composition once per row.
/// Assert: every row returns the exact whole expected FirewallCompositionRefusal variant.
#[test]
fn admit_firewall_composition_refuses_member_slot_cross_slot_and_single_use_violations() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let default_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let apply_rule = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base: default_base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let query_rule = FirewallRuleFormDescriptor::QueryRuleState {
        base: default_base,
        consent_policy: FirewallConsentPolicy::Prompt,
    };
    let custody_secret = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let memory_secret = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let nonce_64_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 64,
    };
    let signed_intent_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    };
    let nonce_32_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };

    let cases = [
        (
            "BRANCH-ACCEPT-UNACCEPTED-RULE-FORM",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([query_rule])),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::UnacceptedRuleForm {
                identifier: FirewallIdentifier::Linux,
                rejected_form: apply_rule,
            },
        ),
        (
            "BRANCH-ACCEPT-CROSS-SLOT-RELATION-VIOLATION: mutation_missing_presence_ahead_of_presence_set",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([apply_rule])),
                        accepted_presence_forms: Some(BTreeSet::from([
                            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                        ])),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    presence_authorization: Some(
                        FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
                    ),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::CrossSlotRelationViolation {
                relation: FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
                rule_form: apply_rule,
                presence_form: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
            },
        ),
        (
            "BRANCH-ACCEPT-CROSS-SLOT-RELATION-VIOLATION: query_carrying_presence",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        operation_kind: Some(FirewallOperationKind::QueryRule),
                        effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(query_rule),
                    presence_authorization: Some(
                        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                    ),
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::CrossSlotRelationViolation {
                relation: FirewallCrossSlotRelation::MutationRequiresSingleUsePresenceAndQueryForbidsPresence,
                rule_form: query_rule,
                presence_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
            },
        ),
        (
            "BRANCH-ACCEPT-UNACCEPTED-PRESENCE-FORM: nonce64_absent_from_member",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_presence_forms: Some(BTreeSet::from([
                            FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
                            FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
                        ])),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    presence_authorization: Some(
                        FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
                    ),
                    ..Default::default()
                })),
                presence_single_use_form: Some(Some(nonce_64_descriptor)),
                ..Default::default()
            }),
            FirewallCompositionRefusal::UnacceptedPresenceForm {
                identifier: FirewallIdentifier::Linux,
                rejected_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
            },
        ),
        (
            "BRANCH-ACCEPT-SECRET-MATERIAL-ON-PRESENCE-SLOT: custody_protected",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                presence_single_use_form: Some(Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: custody_secret,
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot {
                secret_form: custody_secret,
            },
        ),
        (
            "BRANCH-ACCEPT-SECRET-MATERIAL-ON-PRESENCE-SLOT: memory_only_asset_scoped",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                presence_single_use_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: memory_secret,
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::SecretMaterialForbiddenOnPresenceSlot {
                secret_form: memory_secret,
            },
        ),
        (
            "BRANCH-ACCEPT-PRESENCE-SINGLE-USE-FORM-MISMATCH: wrong_byte_length",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                presence_single_use_form: Some(Some(nonce_64_descriptor)),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PresenceSingleUseFormMismatch {
                expected_single_use_form: Some(nonce_32_descriptor),
                actual_single_use_form: nonce_64_descriptor,
            },
        ),
        (
            "BRANCH-ACCEPT-PRESENCE-SINGLE-USE-FORM-MISMATCH: wrong_public_material_kind",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                presence_single_use_form: Some(Some(signed_intent_descriptor)),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PresenceSingleUseFormMismatch {
                expected_single_use_form: Some(nonce_32_descriptor),
                actual_single_use_form: signed_intent_descriptor,
            },
        ),
        (
            "BRANCH-ACCEPT-PRESENCE-SINGLE-USE-FORM-MISMATCH: wrapper_attached_to_read_only_query",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        operation_kind: Some(FirewallOperationKind::QueryRule),
                        effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(query_rule),
                    presence_authorization: Some(
                        FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
                    ),
                })),
                presence_single_use_form: Some(Some(nonce_32_descriptor)),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PresenceSingleUseFormMismatch {
                expected_single_use_form: None,
                actual_single_use_form: nonce_32_descriptor,
            },
        ),
    ];

    for (case_name, params, payload, expected) in cases {
        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected), "case {case_name}");
    }
} // admit_firewall_composition_refuses_member_slot_cross_slot_and_single_use_violations

/// Covers: IC-05, SI-19, ST-06, BRANCH-ACCEPT-PRIVILEGED-PORT-REQUIRES-ELEVATED-SCOPE, BRANCH-ACCEPT-PORT-RANGE-OUTSIDE-MEMBER-ENVELOPE, BRANCH-ACCEPT-EXPLICIT-PORT-SPAN-EXCEEDS-MEMBER-MAXIMUM
/// Contract: admit_firewall_composition refuses privileged ports under UnprivilegedApplicationPrompt, port ranges extending outside the member's admitted_port_envelope, and ExplicitRange spans exceeding max_explicit_range_ports.
/// Arrange: table targeting privileged-port privilege refusal, out-of-envelope refusal (both low and high bounds), and member max explicit range span refusal.
/// Act: invoke admit_firewall_composition once per row.
/// Assert: every row returns the exact whole expected FirewallCompositionRefusal variant.
#[test]
fn admit_firewall_composition_refuses_port_privilege_envelope_and_span_violations() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let privileged_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(443),
        end_port: Some(443),
    });
    let full_envelope = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(MIN_FIREWALL_PORT),
        end_port: Some(MAX_FIREWALL_PORT),
    });
    let default_envelope = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(MIN_UNPRIVILEGED_FIREWALL_PORT),
        end_port: Some(MAX_FIREWALL_PORT),
    });
    let restricted_envelope =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(MIN_UNPRIVILEGED_FIREWALL_PORT),
            end_port: Some(49_151),
        });
    let high_port = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(60_000),
        end_port: Some(60_000),
    });
    let elevated_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
        ..Default::default()
    });
    let explicit_range_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        port_selection_mode: Some(FirewallPortSelectionMode::ExplicitRange),
        ..Default::default()
    });
    let wide_explicit_range =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(6_881),
            end_port: Some(6_896),
        });

    let cases = [
        (
            "BRANCH-ACCEPT-PRIVILEGED-PORT-REQUIRES-ELEVATED-SCOPE",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        admitted_port_envelope: Some(full_envelope),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        port_range: Some(privileged_range),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::PrivilegedPortRequiresElevatedScope {
                port_range: privileged_range,
                privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
                min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            },
        ),
        (
            "BRANCH-ACCEPT-PORT-RANGE-OUTSIDE-MEMBER-ENVELOPE: elevated_below_envelope",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([
                            FirewallRuleFormDescriptor::ApplyConsentedRule {
                                base: elevated_base,
                                consent_policy: FirewallActiveConsentPolicy::Prompt,
                            },
                        ])),
                        admitted_port_envelope: Some(default_envelope),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        port_range: Some(privileged_range),
                        privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: elevated_base,
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope {
                planned_range: privileged_range,
                admitted_envelope: default_envelope,
            },
        ),
        (
            "BRANCH-ACCEPT-PORT-RANGE-OUTSIDE-MEMBER-ENVELOPE: above_upper_bound",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        admitted_port_envelope: Some(restricted_envelope),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        port_range: Some(high_port),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::PortRangeOutsideMemberEnvelope {
                planned_range: high_port,
                admitted_envelope: restricted_envelope,
            },
        ),
        (
            "BRANCH-ACCEPT-EXPLICIT-PORT-SPAN-EXCEEDS-MEMBER-MAXIMUM",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([
                            FirewallRuleFormDescriptor::ApplyConsentedRule {
                                base: explicit_range_base,
                                consent_policy: FirewallActiveConsentPolicy::Prompt,
                            },
                        ])),
                        max_explicit_range_ports: Some(8),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        port_selection_mode: Some(FirewallPortSelectionMode::ExplicitRange),
                        port_range: Some(wide_explicit_range),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: explicit_range_base,
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::ExplicitPortSpanExceedsMemberMaximum {
                port_count: 16,
                member_max_explicit_ports: 8,
            },
        ),
    ];

    for (case_name, params, payload, expected) in cases {
        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected), "case {case_name}");
    }
} // admit_firewall_composition_refuses_port_privilege_envelope_and_span_violations
