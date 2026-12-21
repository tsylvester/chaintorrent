//! Unit tests proving valid firewall composition acceptance, reachability narrowing, operation-kind admission, and canonical `Ord` ordering for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::PeerIpReachability;

use crate::declaration::{
    FIREWALL_OUTPUT_INHERITANCE_RULES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallCrashRepetitionBehavior, FirewallFinalityMode, FirewallIdentifier,
    FirewallInputFormsOverrides, FirewallInterfaceScope,
    FirewallMemberDeclarationConstructorParamsOverrides, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallOutputSlot, FirewallPortRangeConstructorParamsOverrides,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRefusalPosture,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, MAX_FIREWALL_PORT, MIN_FIREWALL_PORT,
    build_firewall_input_forms, build_firewall_member_declaration, build_firewall_port_range,
    build_firewall_rule_base_form, build_firewall_stage_plan_params,
};

use super::admit_firewall_composition;
use super::interface::{
    AdmitFirewallCompositionFn, FirewallAcceptanceDeps, FirewallAcceptanceMode,
    FirewallAcceptanceParams, FirewallAcceptancePayload, FirewallAcceptedForms,
    FirewallFoldFinalityWiring,
};
use super::mock::{
    FirewallAcceptanceDepsOverrides, FirewallAcceptanceParamsOverrides,
    FirewallAcceptancePayloadOverrides, FirewallAcceptedFormsOverrides,
    FirewallFoldFinalityWiringOverrides, build_firewall_acceptance_deps,
    build_firewall_acceptance_params, build_firewall_acceptance_payload,
    build_firewall_accepted_forms, build_firewall_fold_finality_wiring,
};

/// Covers: IC-05, SI-19, ST-06, BRANCH-ACCEPT-VALID
/// Contract: admit_firewall_composition matches AdmitFirewallCompositionFn and admits valid Compensable ApplyRule compositions under PlanFold, ReceiptCheck, and omitted optional payload descriptors.
/// Arrange: default deps, PlanFold and ReceiptCheck params, and default plus omitted-optional payloads.
/// Act: invoke admit_firewall_composition through an AdmitFirewallCompositionFn pointer for each case.
/// Assert: every case returns Ok(FirewallAcceptedForms) matching all computed output-form, inheritance, reachability, execution-scope, effect-mode, crash-repetition, and refusal-posture fields.
#[test]
fn admit_firewall_composition_admits_valid_compensable_apply_fold_and_receipt_check() {
    // Arrange
    let admit: AdmitFirewallCompositionFn = admit_firewall_composition;
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let expected = build_firewall_accepted_forms(FirewallAcceptedFormsOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-VALID: default_plan_fold",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
        ),
        (
            "BRANCH-ACCEPT-VALID: receipt_check",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                check_mode: Some(FirewallAcceptanceMode::ReceiptCheck),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
        ),
        (
            "BRANCH-ACCEPT-VALID: omitted_optional_payload_constraints",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                expected_principal_form: Some(None),
                presence_single_use_form: Some(None),
                execution_scope: Some(None),
                ..Default::default()
            }),
        ),
    ];

    for (case_name, params, payload) in cases {
        // Act
        let actual = admit(&deps, params, payload);

        // Assert
        assert_eq!(actual, Ok(expected.clone()), "case {case_name}");
        if let Ok(accepted) = actual {
            assert_eq!(
                accepted.output_slot,
                FirewallOutputSlot::RuleOutcome,
                "case {case_name}"
            );
            assert_eq!(
                accepted.output_inheritance_rules, &FIREWALL_OUTPUT_INHERITANCE_RULES,
                "case {case_name}"
            );
        }
    }
} // admit_firewall_composition_admits_valid_compensable_apply_fold_and_receipt_check

/// Covers: IC-05, ST-06, BRANCH-ACCEPT-VALID
/// Contract: admit_firewall_composition computes each interface scope's non-bogon PeerIpReachability set when required_reachability is None and narrows it to the singleton {requested} when Some(requested) is admitted.
/// Arrange: valid params and payloads spanning every FirewallInterfaceScope variant with both None and admitted Some(PeerIpReachability).
/// Act: invoke admit_firewall_composition for each scope and reachability case.
/// Assert: admitted_interface_reachabilities equals the exact expected non-bogon BTreeSet and excludes PeerIpReachability::Bogon in every case.
#[test]
fn admit_firewall_composition_narrows_or_preserves_admitted_interface_reachabilities_by_scope() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-ACCEPT-VALID: loopback_unconstrained",
            FirewallInterfaceScope::Loopback,
            None,
            BTreeSet::from([PeerIpReachability::Loopback]),
        ),
        (
            "BRANCH-ACCEPT-VALID: loopback_narrowed",
            FirewallInterfaceScope::Loopback,
            Some(PeerIpReachability::Loopback),
            BTreeSet::from([PeerIpReachability::Loopback]),
        ),
        (
            "BRANCH-ACCEPT-VALID: local_network_unconstrained",
            FirewallInterfaceScope::LocalNetwork,
            None,
            BTreeSet::from([
                PeerIpReachability::PrivateOrLan,
                PeerIpReachability::Loopback,
            ]),
        ),
        (
            "BRANCH-ACCEPT-VALID: local_network_narrowed_private",
            FirewallInterfaceScope::LocalNetwork,
            Some(PeerIpReachability::PrivateOrLan),
            BTreeSet::from([PeerIpReachability::PrivateOrLan]),
        ),
        (
            "BRANCH-ACCEPT-VALID: global_unicast_unconstrained",
            FirewallInterfaceScope::GlobalUnicast,
            None,
            BTreeSet::from([PeerIpReachability::GlobalUnicast]),
        ),
        (
            "BRANCH-ACCEPT-VALID: global_unicast_narrowed",
            FirewallInterfaceScope::GlobalUnicast,
            Some(PeerIpReachability::GlobalUnicast),
            BTreeSet::from([PeerIpReachability::GlobalUnicast]),
        ),
        (
            "BRANCH-ACCEPT-VALID: all_unconstrained",
            FirewallInterfaceScope::All,
            None,
            BTreeSet::from([
                PeerIpReachability::GlobalUnicast,
                PeerIpReachability::PrivateOrLan,
                PeerIpReachability::Loopback,
            ]),
        ),
        (
            "BRANCH-ACCEPT-VALID: all_narrowed_loopback",
            FirewallInterfaceScope::All,
            Some(PeerIpReachability::Loopback),
            BTreeSet::from([PeerIpReachability::Loopback]),
        ),
        (
            "BRANCH-ACCEPT-VALID: specific_endpoint_unconstrained",
            FirewallInterfaceScope::SpecificEndpoint,
            None,
            BTreeSet::from([
                PeerIpReachability::GlobalUnicast,
                PeerIpReachability::PrivateOrLan,
                PeerIpReachability::Loopback,
            ]),
        ),
        (
            "BRANCH-ACCEPT-VALID: specific_endpoint_narrowed_global",
            FirewallInterfaceScope::SpecificEndpoint,
            Some(PeerIpReachability::GlobalUnicast),
            BTreeSet::from([PeerIpReachability::GlobalUnicast]),
        ),
    ];

    for (case_name, interface_scope, required_reachability, expected_reachabilities) in cases {
        let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
            interface_scope: Some(interface_scope),
            ..Default::default()
        });
        let rule_spec = FirewallRuleFormDescriptor::ApplyConsentedRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        };
        let params = build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
            declaration: Some(build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides {
                    accepted_rule_forms: Some(BTreeSet::from([
                        rule_spec,
                        FirewallRuleFormDescriptor::CompensateRule {
                            base,
                            consent_policy: FirewallConsentPolicy::Prompt,
                        },
                        FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                            base,
                            consent_policy: FirewallActiveConsentPolicy::Prompt,
                        },
                    ])),
                    ..Default::default()
                },
            )),
            plan_params: Some(build_firewall_stage_plan_params(
                FirewallStagePlanParamsConstructorParamsOverrides {
                    interface_scope: Some(interface_scope),
                    ..Default::default()
                },
            )),
            required_reachability: Some(required_reachability),
            ..Default::default()
        });
        let payload = build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
            input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                rule_spec: Some(rule_spec),
                ..Default::default()
            })),
            ..Default::default()
        });
        let expected = build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
            rule_outcome_form: Some(FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            }),
            admitted_interface_reachabilities: Some(expected_reachabilities),
            ..Default::default()
        });

        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(actual, Ok(expected), "case {case_name}");
    }
} // admit_firewall_composition_narrows_or_preserves_admitted_interface_reachabilities_by_scope

/// Covers: IC-05, SI-19, ST-06, BRANCH-ACCEPT-VALID
/// Contract: admit_firewall_composition admits ReadOnly QueryRule, Resumable ApplyRule, CompensateRule, FinalizeRule, and ElevatedSystemRule on privileged ports with exact derived output forms, execution scopes, and crash-repetition behaviors.
/// Arrange: five valid operation/finality/privilege compositions with matching declarations, fold wiring, and slot descriptors.
/// Act: invoke admit_firewall_composition on each composition.
/// Assert: each returns the exact expected FirewallAcceptedForms record.
#[test]
fn admit_firewall_composition_admits_query_compensate_finalize_and_resumable_stages() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let default_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let elevated_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
        ..Default::default()
    });
    let privileged_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(443),
        end_port: Some(443),
    });
    let full_envelope = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(MIN_FIREWALL_PORT),
        end_port: Some(MAX_FIREWALL_PORT),
    });

    let cases = [
        (
            "BRANCH-ACCEPT-VALID: read_only_query_rule",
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
                        compensation_wired: Some(false),
                        finalizer_wired: Some(false),
                        strictly_downstream_of_refusal_stages: Some(false),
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
            build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
                rule_outcome_form: Some(FirewallOutputFormDescriptor::ObservedRuleStatus {
                    base: default_base,
                    consent_policy: FirewallConsentPolicy::Prompt,
                }),
                consumed_single_use_presence_form: Some(None),
                effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
                crash_repetition_behavior: Some(
                    FirewallCrashRepetitionBehavior::ReadOnlySafeReplay,
                ),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ACCEPT-VALID: resumable_apply_downstream_of_refusals",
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
                        strictly_downstream_of_refusal_stages: Some(true),
                    }),
                )),
                ..Default::default()
            }),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
                rule_outcome_form: Some(FirewallOutputFormDescriptor::CommittedRuleActive {
                    base: default_base,
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                }),
                effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                }),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ACCEPT-VALID: compensable_compensate_rule",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        operation_kind: Some(FirewallOperationKind::CompensateRule),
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
                execution_scope: Some(Some(ExecutionIdempotencyScopeKind::SagaCompensation)),
                ..Default::default()
            }),
            build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
                rule_outcome_form: Some(FirewallOutputFormDescriptor::CompensatedRuleRemoved {
                    base: default_base,
                    consent_policy: FirewallConsentPolicy::Prompt,
                }),
                admitted_execution_scopes: Some(BTreeSet::from([
                    ExecutionIdempotencyScopeKind::StageExecution,
                    ExecutionIdempotencyScopeKind::InnerFamilyCall,
                    ExecutionIdempotencyScopeKind::SagaCompensation,
                ])),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ACCEPT-VALID: compensable_finalize_rule",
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
                        finalizer_wired: Some(false),
                        strictly_downstream_of_refusal_stages: Some(false),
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
            build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
                rule_outcome_form: Some(FirewallOutputFormDescriptor::CommittedRuleActive {
                    base: default_base,
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                }),
                admitted_execution_scopes: Some(BTreeSet::from([
                    ExecutionIdempotencyScopeKind::SagaFinalizer,
                ])),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-ACCEPT-VALID: elevated_scope_privileged_port_within_envelope",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
                declaration: Some(build_firewall_member_declaration(
                    FirewallMemberDeclarationConstructorParamsOverrides {
                        accepted_rule_forms: Some(BTreeSet::from([
                            FirewallRuleFormDescriptor::ApplyConsentedRule {
                                base: elevated_base,
                                consent_policy: FirewallActiveConsentPolicy::Prompt,
                            },
                            FirewallRuleFormDescriptor::CompensateRule {
                                base: elevated_base,
                                consent_policy: FirewallConsentPolicy::Prompt,
                            },
                            FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                                base: elevated_base,
                                consent_policy: FirewallActiveConsentPolicy::Prompt,
                            },
                        ])),
                        admitted_port_envelope: Some(full_envelope),
                        refusal_posture: Some(FirewallRefusalPosture::NoPostAdmissionRefusal),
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
            build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
                rule_outcome_form: Some(FirewallOutputFormDescriptor::ProvisionalRuleApplied {
                    base: elevated_base,
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                }),
                admitted_port_range: Some(privileged_range),
                refusal_posture: Some(FirewallRefusalPosture::NoPostAdmissionRefusal),
                ..Default::default()
            }),
        ),
    ];

    for (case_name, params, payload, expected) in cases {
        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(actual, Ok(expected), "case {case_name}");
    }
} // admit_firewall_composition_admits_query_compensate_finalize_and_resumable_stages

/// Covers: IC-05, BRANCH-CLOSED-SET-ORDER
/// Contract: FirewallAcceptanceMode orders ReceiptCheck ahead of PlanFold and every acceptance record type sorts deterministically by declared field order and round-trips through BTreeSet.
/// Arrange: sample values for FirewallAcceptanceMode, FirewallAcceptanceDeps, FirewallFoldFinalityWiring, FirewallAcceptanceParams, FirewallAcceptancePayload, and FirewallAcceptedForms.
/// Act: collect reversed sequences into BTreeSets and verify strict pairwise ordering.
/// Assert: every BTreeSet yields the exact strictly ascending sequence matching declared variant and field order.
#[test]
fn acceptance_mode_and_records_order_canonically_in_btreeset() {
    // Arrange
    let deps_a = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let deps_b = FirewallAcceptanceDeps;

    let wiring_low = build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
        compensation_wired: Some(false),
        finalizer_wired: Some(false),
        strictly_downstream_of_refusal_stages: Some(false),
    });
    let wiring_mid = build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
        compensation_wired: Some(false),
        finalizer_wired: Some(true),
        strictly_downstream_of_refusal_stages: Some(false),
    });
    let wiring_high = build_firewall_fold_finality_wiring(FirewallFoldFinalityWiringOverrides {
        compensation_wired: Some(true),
        finalizer_wired: Some(true),
        strictly_downstream_of_refusal_stages: Some(false),
    });

    let mode_receipt = FirewallAcceptanceMode::ReceiptCheck;
    let mode_fold_low = FirewallAcceptanceMode::PlanFold(wiring_low);
    let mode_fold_high = FirewallAcceptanceMode::PlanFold(wiring_high);

    let params_low = build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
        check_mode: Some(mode_receipt),
        ..Default::default()
    });
    let params_high = build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
        check_mode: Some(mode_fold_high),
        ..Default::default()
    });

    let payload_low = build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
        expected_principal_form: Some(None),
        ..Default::default()
    });
    let payload_mid = build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
        expected_principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        ..Default::default()
    });
    let payload_high = build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
        expected_principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
        ..Default::default()
    });

    let forms_low = build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
        member_identifier: Some(FirewallIdentifier::Windows),
        ..Default::default()
    });
    let forms_mid = build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
        member_identifier: Some(FirewallIdentifier::Macos),
        ..Default::default()
    });
    let forms_high = build_firewall_accepted_forms(FirewallAcceptedFormsOverrides {
        member_identifier: Some(FirewallIdentifier::Linux),
        ..Default::default()
    });

    // Act
    let ordered_deps: Vec<FirewallAcceptanceDeps> =
        BTreeSet::from([deps_a, deps_b]).into_iter().collect();
    let ordered_wirings: Vec<FirewallFoldFinalityWiring> =
        BTreeSet::from([wiring_high, wiring_low, wiring_mid])
            .into_iter()
            .collect();
    let ordered_modes: Vec<FirewallAcceptanceMode> =
        BTreeSet::from([mode_fold_high, mode_receipt, mode_fold_low])
            .into_iter()
            .collect();
    let ordered_params: Vec<FirewallAcceptanceParams> =
        BTreeSet::from([params_high.clone(), params_low.clone()])
            .into_iter()
            .collect();
    let ordered_payloads: Vec<FirewallAcceptancePayload> =
        BTreeSet::from([payload_high, payload_low, payload_mid])
            .into_iter()
            .collect();
    let ordered_forms: Vec<FirewallAcceptedForms> =
        BTreeSet::from([forms_high.clone(), forms_low.clone(), forms_mid.clone()])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(ordered_deps, vec![FirewallAcceptanceDeps]);
    assert_eq!(ordered_wirings, vec![wiring_low, wiring_mid, wiring_high]);
    assert_eq!(
        ordered_modes,
        vec![mode_receipt, mode_fold_low, mode_fold_high]
    );
    assert_eq!(ordered_params, vec![params_low, params_high]);
    assert_eq!(
        ordered_payloads,
        vec![payload_low, payload_mid, payload_high]
    );
    assert_eq!(ordered_forms, vec![forms_low, forms_mid, forms_high]);
} // acceptance_mode_and_records_order_canonically_in_btreeset
