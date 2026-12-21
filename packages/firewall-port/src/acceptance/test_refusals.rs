//! Unit tests proving rule-descriptor, reachability, and execution-scope refusal branches for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::swarm_locators::PeerIpReachability;

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallFinalityMode, FirewallIdentifier,
    FirewallInputFormsOverrides, FirewallInterfaceScope, FirewallOperationKind,
    FirewallPortMappingPolicy, FirewallPortSelectionMode, FirewallPrivilegeScope,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, FirewallTransportProtocol,
    build_firewall_input_forms, build_firewall_rule_base_form, build_firewall_stage_plan_params,
};

use super::admit_firewall_composition;
use super::interface::FirewallCompositionRefusal;
use super::mock::{
    FirewallAcceptanceDepsOverrides, FirewallAcceptanceParamsOverrides,
    FirewallAcceptancePayloadOverrides, build_firewall_acceptance_deps,
    build_firewall_acceptance_params, build_firewall_acceptance_payload,
};

/// Covers: IC-05, SI-19, ST-06, BRANCH-ACCEPT-PLATFORM-MISMATCH, BRANCH-ACCEPT-PRINCIPAL-FORM-MISMATCH, BRANCH-ACCEPT-INCOMPATIBLE-OPERATION-EFFECT-MODE, BRANCH-ACCEPT-OPERATION-KIND-MISMATCH, BRANCH-ACCEPT-CONSENT-POLICY-MISMATCH, BRANCH-ACCEPT-PRIVILEGE-SCOPE-MISMATCH, BRANCH-ACCEPT-TRANSPORT-PROTOCOL-MISMATCH, BRANCH-ACCEPT-PORT-SELECTION-MODE-MISMATCH, BRANCH-ACCEPT-INTERFACE-SCOPE-MISMATCH, BRANCH-ACCEPT-PORT-MAPPING-POLICY-MISMATCH
/// Contract: admit_firewall_composition refuses platform, principal, operation/effect-mode, operation-kind, consent-policy, privilege-scope, transport-protocol, port-selection-mode, interface-scope, and port-mapping mismatches in declared precedence order.
/// Arrange: table of single-defect params/payload pairs targeting each descriptor-parity refusal branch.
/// Act: invoke admit_firewall_composition once per row.
/// Assert: every row returns the exact whole expected FirewallCompositionRefusal variant.
#[test]
fn admit_firewall_composition_refuses_rule_and_plan_descriptor_mismatches() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let default_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-PLATFORM-MISMATCH",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
                            platform: Some(FirewallIdentifier::Windows),
                            ..Default::default()
                        }),
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PlatformMismatch {
                declared_identifier: FirewallIdentifier::Linux,
                actual_platform: FirewallIdentifier::Windows,
            },
        ),
        (
            "BRANCH-ACCEPT-PRINCIPAL-FORM-MISMATCH",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                expected_principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-OPERATION-EFFECT-MODE: query_under_irreversible",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::QueryRuleState {
                        base: default_base,
                        consent_policy: FirewallConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::IncompatibleOperationAndEffectMode {
                rule_operation: FirewallOperationKind::QueryRule,
                stage_effect_mode: FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Compensable,
                },
            },
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-OPERATION-EFFECT-MODE: apply_under_read_only",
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
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides::default()),
            FirewallCompositionRefusal::IncompatibleOperationAndEffectMode {
                rule_operation: FirewallOperationKind::ApplyRule,
                stage_effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
            },
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-OPERATION-EFFECT-MODE: finalize_under_resumable",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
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
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                        base: default_base,
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::IncompatibleOperationAndEffectMode {
                rule_operation: FirewallOperationKind::FinalizeRule,
                stage_effect_mode: FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                },
            },
        ),
        (
            "BRANCH-ACCEPT-OPERATION-KIND-MISMATCH: compensate_for_apply",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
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
            FirewallCompositionRefusal::OperationKindMismatch {
                planned_operation: FirewallOperationKind::ApplyRule,
                actual_operation: FirewallOperationKind::CompensateRule,
            },
        ),
        (
            "BRANCH-ACCEPT-OPERATION-KIND-MISMATCH: finalize_for_apply",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                        base: default_base,
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::OperationKindMismatch {
                planned_operation: FirewallOperationKind::ApplyRule,
                actual_operation: FirewallOperationKind::FinalizeRule,
            },
        ),
        (
            "BRANCH-ACCEPT-CONSENT-POLICY-MISMATCH",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: default_base,
                        consent_policy: FirewallActiveConsentPolicy::PreConsented,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::ConsentPolicyMismatch {
                planned_consent_policy: FirewallConsentPolicy::Prompt,
                actual_consent_policy: FirewallConsentPolicy::PreConsented,
            },
        ),
        (
            "BRANCH-ACCEPT-PRIVILEGE-SCOPE-MISMATCH",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
                            privilege_scope: Some(FirewallPrivilegeScope::ElevatedSystemRule),
                            ..Default::default()
                        }),
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PrivilegeScopeMismatch {
                planned_privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
                actual_privilege_scope: FirewallPrivilegeScope::ElevatedSystemRule,
            },
        ),
        (
            "BRANCH-ACCEPT-TRANSPORT-PROTOCOL-MISMATCH",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
                            protocol: Some(FirewallTransportProtocol::Tcp),
                            ..Default::default()
                        }),
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::TransportProtocolMismatch {
                planned_protocol: FirewallTransportProtocol::TcpAndUdp,
                actual_protocol: FirewallTransportProtocol::Tcp,
            },
        ),
        (
            "BRANCH-ACCEPT-PORT-SELECTION-MODE-MISMATCH",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
                            port_selection_mode: Some(FirewallPortSelectionMode::Random),
                            ..Default::default()
                        }),
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PortSelectionModeMismatch {
                planned_mode: FirewallPortSelectionMode::ExplicitPort,
                actual_mode: FirewallPortSelectionMode::Random,
            },
        ),
        (
            "BRANCH-ACCEPT-INTERFACE-SCOPE-MISMATCH",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
                            interface_scope: Some(FirewallInterfaceScope::Loopback),
                            ..Default::default()
                        }),
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::InterfaceScopeMismatch {
                planned_scope: FirewallInterfaceScope::All,
                actual_scope: FirewallInterfaceScope::Loopback,
            },
        ),
        (
            "BRANCH-ACCEPT-PORT-MAPPING-POLICY-MISMATCH",
            build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides::default()),
            build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
                input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                    rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                        base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
                            port_mapping: Some(FirewallPortMappingPolicy::Off),
                            ..Default::default()
                        }),
                        consent_policy: FirewallActiveConsentPolicy::Prompt,
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            FirewallCompositionRefusal::PortMappingPolicyMismatch {
                planned_policy: FirewallPortMappingPolicy::On,
                actual_policy: FirewallPortMappingPolicy::Off,
            },
        ),
    ];

    for (case_name, params, payload, expected) in cases {
        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(actual, Err(expected), "case {case_name}");
    }
} // admit_firewall_composition_refuses_rule_and_plan_descriptor_mismatches

/// Covers: IC-05, ST-06, BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY
/// Contract: admit_firewall_composition refuses PeerIpReachability::Bogon under every interface scope and refuses non-bogon reachabilities outside the planned scope's admitted set.
/// Arrange: table of disallowed (FirewallInterfaceScope, PeerIpReachability) pairs across all five interface scopes.
/// Act: invoke admit_firewall_composition once per row with matching rule-form and plan interface_scope.
/// Assert: every row returns DisallowedInterfaceReachability carrying the exact interface_scope and requested_reachability.
#[test]
fn admit_firewall_composition_refuses_disallowed_interface_reachability() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let cases = [
        (
            "BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY: all_bogon",
            FirewallInterfaceScope::All,
            PeerIpReachability::Bogon,
        ),
        (
            "BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY: loopback_bogon",
            FirewallInterfaceScope::Loopback,
            PeerIpReachability::Bogon,
        ),
        (
            "BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY: loopback_private",
            FirewallInterfaceScope::Loopback,
            PeerIpReachability::PrivateOrLan,
        ),
        (
            "BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY: local_network_bogon",
            FirewallInterfaceScope::LocalNetwork,
            PeerIpReachability::Bogon,
        ),
        (
            "BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY: local_network_global",
            FirewallInterfaceScope::LocalNetwork,
            PeerIpReachability::GlobalUnicast,
        ),
        (
            "BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY: global_unicast_bogon",
            FirewallInterfaceScope::GlobalUnicast,
            PeerIpReachability::Bogon,
        ),
        (
            "BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY: global_unicast_loopback",
            FirewallInterfaceScope::GlobalUnicast,
            PeerIpReachability::Loopback,
        ),
        (
            "BRANCH-ACCEPT-DISALLOWED-INTERFACE-REACHABILITY: specific_endpoint_bogon",
            FirewallInterfaceScope::SpecificEndpoint,
            PeerIpReachability::Bogon,
        ),
    ];

    for (case_name, interface_scope, requested_reachability) in cases {
        let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
            interface_scope: Some(interface_scope),
            ..Default::default()
        });
        let params = build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
            plan_params: Some(build_firewall_stage_plan_params(
                FirewallStagePlanParamsConstructorParamsOverrides {
                    interface_scope: Some(interface_scope),
                    ..Default::default()
                },
            )),
            required_reachability: Some(Some(requested_reachability)),
            ..Default::default()
        });
        let payload = build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
            input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                rule_spec: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                    base,
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                }),
                ..Default::default()
            })),
            ..Default::default()
        });

        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(
            actual,
            Err(
                FirewallCompositionRefusal::DisallowedInterfaceReachability {
                    interface_scope,
                    requested_reachability,
                }
            ),
            "case {case_name}"
        );
    }
} // admit_firewall_composition_refuses_disallowed_interface_reachability

/// Covers: IC-05, BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE
/// Contract: admit_firewall_composition refuses every ExecutionIdempotencyScopeKind disallowed for the planned FirewallOperationKind.
/// Arrange: table pairing ApplyRule, QueryRule, CompensateRule, and FinalizeRule with each disallowed ExecutionIdempotencyScopeKind.
/// Act: invoke admit_firewall_composition once per row.
/// Assert: every row returns IncompatibleExecutionScope carrying the planned operation and disallowed scope.
#[test]
fn admit_firewall_composition_refuses_incompatible_execution_scope() {
    // Arrange
    let deps = build_firewall_acceptance_deps(FirewallAcceptanceDepsOverrides);
    let default_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let cases = [
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE: apply_saga_compensation",
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallRuleFormDescriptor::ApplyConsentedRule {
                base: default_base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE: apply_saga_finalizer",
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallRuleFormDescriptor::ApplyConsentedRule {
                base: default_base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE: query_saga_compensation",
            FirewallOperationKind::QueryRule,
            FirewallStageEffectMode::ReadOnlyInspection,
            FirewallRuleFormDescriptor::QueryRuleState {
                base: default_base,
                consent_policy: FirewallConsentPolicy::Prompt,
            },
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE: query_saga_finalizer",
            FirewallOperationKind::QueryRule,
            FirewallStageEffectMode::ReadOnlyInspection,
            FirewallRuleFormDescriptor::QueryRuleState {
                base: default_base,
                consent_policy: FirewallConsentPolicy::Prompt,
            },
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE: compensate_saga_finalizer",
            FirewallOperationKind::CompensateRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallRuleFormDescriptor::CompensateRule {
                base: default_base,
                consent_policy: FirewallConsentPolicy::Prompt,
            },
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE: finalize_stage_execution",
            FirewallOperationKind::FinalizeRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base: default_base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            ExecutionIdempotencyScopeKind::StageExecution,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE: finalize_inner_family_call",
            FirewallOperationKind::FinalizeRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base: default_base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ),
        (
            "BRANCH-ACCEPT-INCOMPATIBLE-EXECUTION-SCOPE: finalize_saga_compensation",
            FirewallOperationKind::FinalizeRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                base: default_base,
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
    ];

    for (case_name, operation, effect_mode, rule_spec, scope) in cases {
        let params = build_firewall_acceptance_params(FirewallAcceptanceParamsOverrides {
            plan_params: Some(build_firewall_stage_plan_params(
                FirewallStagePlanParamsConstructorParamsOverrides {
                    operation_kind: Some(operation),
                    effect_mode: Some(effect_mode),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let payload = build_firewall_acceptance_payload(FirewallAcceptancePayloadOverrides {
            input_forms: Some(build_firewall_input_forms(FirewallInputFormsOverrides {
                rule_spec: Some(rule_spec),
                ..Default::default()
            })),
            execution_scope: Some(Some(scope)),
            ..Default::default()
        });

        // Act
        let actual = admit_firewall_composition(&deps, params, payload);

        // Assert
        assert_eq!(
            actual,
            Err(FirewallCompositionRefusal::IncompatibleExecutionScope { operation, scope }),
            "case {case_name}"
        );
    }
} // admit_firewall_composition_refuses_incompatible_execution_scope
