//! Unit tests for [`super`] covering `admits_input_forms`, `admits_rule_spec`, and `derive_output_form`.

use std::collections::BTreeSet;

use firewall_port::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallDeclarationError,
    FirewallFinalityMode, FirewallIdentifier, FirewallInputForms, FirewallInterfaceScope,
    FirewallInterfaceTargetConstructorParamsOverrides, FirewallInterfaceTargetKind,
    FirewallMemberDeclarationConstructorParamsOverrides, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPortMappingPolicy,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallPresenceSlotFormDescriptor, FirewallPrivilegeScope, FirewallRuleBaseForm,
    FirewallRuleFormDescriptor, FirewallRuleSpecConstructorParamsOverrides,
    FirewallStageEffectMode, FirewallTransportProtocol, build_firewall_interface_target,
    build_firewall_member_declaration, build_firewall_port_range, build_firewall_rule_spec,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::settings::{DEFAULT_ENVELOPE_END_PORT, DEFAULT_ENVELOPE_START_PORT};

use super::{
    LinuxFirewallDeclarationError, LinuxFirewallDeclarationOverrides,
    build_linux_firewall_declaration,
};

fn sample_linux_base(
    platform: FirewallIdentifier,
    port_selection_mode: FirewallPortSelectionMode,
    privilege_scope: FirewallPrivilegeScope,
) -> FirewallRuleBaseForm {
    FirewallRuleBaseForm {
        platform,
        protocol: FirewallTransportProtocol::Tcp,
        port_selection_mode,
        interface_scope: FirewallInterfaceScope::All,
        port_mapping: FirewallPortMappingPolicy::On,
        privilege_scope,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    }
}

/// Covers: SI-19, ST-06, BRANCH-ADMIT-INPUT-FORMS-RULE-REFUSED, BRANCH-ADMIT-INPUT-FORMS-PRESENCE-REFUSED, BRANCH-ADMIT-INPUT-FORMS-VALID
/// Contract: `admits_input_forms` refuses unaccepted rule forms, refuses unaccepted or cross-slot-violating presence forms, and admits valid Linux mutation and query pairs.
/// Arrange: default Linux declaration, narrowed-presence Linux declaration, Windows rule form, cross-slot-violating pairs, and valid pairs.
/// Act: invoke `admits_input_forms` on each case.
/// Assert: unaccepted rule forms yield `RuleFormNotAccepted`, presence violations yield `PresenceSlotFormNotAccepted`, and valid pairs return `Ok(())`.
#[test]
fn admits_input_forms_enforces_rule_set_and_cross_slot_presence() {
    // Arrange
    let decl = build_linux_firewall_declaration(LinuxFirewallDeclarationOverrides::default());
    let linux_apply = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base: sample_linux_base(
            FirewallIdentifier::Linux,
            FirewallPortSelectionMode::ExplicitPort,
            FirewallPrivilegeScope::ElevatedSystemRule,
        ),
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let linux_query = FirewallRuleFormDescriptor::QueryRuleState {
        base: sample_linux_base(
            FirewallIdentifier::Linux,
            FirewallPortSelectionMode::Random,
            FirewallPrivilegeScope::ElevatedSystemRule,
        ),
        consent_policy: FirewallConsentPolicy::Prompt,
    };
    let windows_apply = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base: sample_linux_base(
            FirewallIdentifier::Windows,
            FirewallPortSelectionMode::ExplicitPort,
            FirewallPrivilegeScope::ElevatedSystemRule,
        ),
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let narrowed_member =
        build_firewall_member_declaration(FirewallMemberDeclarationConstructorParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            accepted_rule_forms: Some(BTreeSet::from([linux_apply, linux_query])),
            accepted_presence_forms: Some(BTreeSet::from([
                FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
                FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
            ])),
            ..Default::default()
        });
    let narrowed_decl = build_linux_firewall_declaration(LinuxFirewallDeclarationOverrides {
        member_declaration: Some(narrowed_member),
        ..Default::default()
    });

    // Act
    let wrong_platform = decl.admits_input_forms(FirewallInputForms {
        rule_spec: windows_apply,
        presence_authorization: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
    });
    let mutation_without_nonce = decl.admits_input_forms(FirewallInputForms {
        rule_spec: linux_apply,
        presence_authorization: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
    });
    let query_with_nonce = decl.admits_input_forms(FirewallInputForms {
        rule_spec: linux_query,
        presence_authorization: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
    });
    let unaccepted_nonce_width = narrowed_decl.admits_input_forms(FirewallInputForms {
        rule_spec: linux_apply,
        presence_authorization: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
    });
    let valid_mutation = decl.admits_input_forms(FirewallInputForms {
        rule_spec: linux_apply,
        presence_authorization: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
    });
    let valid_query = decl.admits_input_forms(FirewallInputForms {
        rule_spec: linux_query,
        presence_authorization: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
    });

    // Assert
    assert_eq!(
        wrong_platform,
        Err(LinuxFirewallDeclarationError::RuleFormNotAccepted {
            operation: FirewallOperationKind::ApplyRule,
            platform: FirewallIdentifier::Windows,
        })
    );
    assert_eq!(
        mutation_without_nonce,
        Err(LinuxFirewallDeclarationError::PresenceSlotFormNotAccepted {
            operation: FirewallOperationKind::ApplyRule,
            presence_form: FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery,
        })
    );
    assert_eq!(
        query_with_nonce,
        Err(LinuxFirewallDeclarationError::PresenceSlotFormNotAccepted {
            operation: FirewallOperationKind::QueryRule,
            presence_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
        })
    );
    assert_eq!(
        unaccepted_nonce_width,
        Err(LinuxFirewallDeclarationError::PresenceSlotFormNotAccepted {
            operation: FirewallOperationKind::ApplyRule,
            presence_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
        })
    );
    assert_eq!(valid_mutation, Ok(()));
    assert_eq!(valid_query, Ok(()));
} // admits_input_forms_enforces_rule_set_and_cross_slot_presence

/// Covers: SI-19, ST-06, BRANCH-ADMIT-RULE-SPEC-FORM-REFUSED, BRANCH-ADMIT-RULE-SPEC-ENVELOPE-REFUSED, BRANCH-ADMIT-RULE-SPEC-SPAN-REFUSED, BRANCH-ADMIT-RULE-SPEC-VALID
/// Contract: `admits_rule_spec` refuses unaccepted rule forms, port ranges outside `admitted_port_envelope`, and spans violating `max_explicit_range_ports`, and admits conforming Linux specs.
/// Arrange: default Linux declaration (envelope 49152..=65535, span cap 16) and four `FirewallRuleSpec` values.
/// Act: invoke `admits_rule_spec` on wrong-platform, out-of-envelope, over-span, and valid specs.
/// Assert: each refusal returns its exact typed error and the valid spec returns `Ok(())`.
#[test]
fn admits_rule_spec_enforces_form_envelope_and_span_cap() {
    // Arrange
    let decl = build_linux_firewall_declaration(LinuxFirewallDeclarationOverrides::default());
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let all_interfaces =
        build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
            target: Some(FirewallInterfaceTargetKind::AllInterfaces),
        });
    let linux_explicit_range_form = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base: sample_linux_base(
            FirewallIdentifier::Linux,
            FirewallPortSelectionMode::ExplicitRange,
            FirewallPrivilegeScope::ElevatedSystemRule,
        ),
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let wrong_platform_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
            rule_form: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                base: sample_linux_base(
                    FirewallIdentifier::Windows,
                    FirewallPortSelectionMode::ExplicitPort,
                    FirewallPrivilegeScope::ElevatedSystemRule,
                ),
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            }),
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(50_000_u16),
                    end_port: Some(50_000_u16),
                },
            )),
            interface_target: Some(all_interfaces),
            authorizing_principal: Some(principal.clone()),
            ..Default::default()
        });
    let out_of_envelope_range =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(6_881_u16),
            end_port: Some(6_885_u16),
        });
    let out_of_envelope_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
            rule_form: Some(linux_explicit_range_form),
            port_range: Some(out_of_envelope_range),
            interface_target: Some(all_interfaces),
            authorizing_principal: Some(principal.clone()),
            ..Default::default()
        });
    let over_span_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(linux_explicit_range_form),
        port_range: Some(build_firewall_port_range(
            FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(50_000_u16),
                end_port: Some(50_016_u16),
            },
        )),
        interface_target: Some(all_interfaces),
        authorizing_principal: Some(principal.clone()),
        ..Default::default()
    });
    let valid_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(linux_explicit_range_form),
        port_range: Some(build_firewall_port_range(
            FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(50_000_u16),
                end_port: Some(50_015_u16),
            },
        )),
        interface_target: Some(all_interfaces),
        authorizing_principal: Some(principal),
        ..Default::default()
    });

    // Act
    let wrong_res = decl.admits_rule_spec(&wrong_platform_spec);
    let envelope_res = decl.admits_rule_spec(&out_of_envelope_spec);
    let span_res = decl.admits_rule_spec(&over_span_spec);
    let valid_res = decl.admits_rule_spec(&valid_spec);

    // Assert
    assert_eq!(
        wrong_res,
        Err(LinuxFirewallDeclarationError::RuleFormNotAccepted {
            operation: FirewallOperationKind::ApplyRule,
            platform: FirewallIdentifier::Windows,
        })
    );
    assert_eq!(
        envelope_res,
        Err(
            LinuxFirewallDeclarationError::PortRangeOutsideAdmittedEnvelope {
                requested: out_of_envelope_range,
                admitted_envelope: build_firewall_port_range(
                    FirewallPortRangeConstructorParamsOverrides {
                        start_port: Some(DEFAULT_ENVELOPE_START_PORT),
                        end_port: Some(DEFAULT_ENVELOPE_END_PORT),
                    }
                ),
            }
        )
    );
    assert_eq!(
        span_res,
        Err(LinuxFirewallDeclarationError::FirewallDeclaration(
            FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                mode: FirewallPortSelectionMode::ExplicitRange,
                port_count: 17_u16,
                max_explicit_span: 16_u16,
            }
        ))
    );
    assert_eq!(valid_res, Ok(()));
} // admits_rule_spec_enforces_form_envelope_and_span_cap

/// Covers: SI-19, ST-06, BRANCH-DERIVE-OUTPUT-FORM-UNACCEPTED-RULE, BRANCH-DERIVE-OUTPUT-FORM-INCOMPATIBLE-EFFECT, BRANCH-DERIVE-OUTPUT-FORM-VALID
/// Contract: `derive_output_form` rejects unaccepted rule forms, surfaces upstream incompatible-effect refusals, and derives all four inherited output forms for accepted Linux rules.
/// Arrange: default Linux declaration, unaccepted macOS form, and accepted apply/query/compensate/finalize forms.
/// Act: invoke `derive_output_form` across unaccepted, incompatible-effect, and valid combinations.
/// Assert: refusals return exact typed errors and valid calls return exact `ProvisionalRuleApplied`, `CommittedRuleActive`, `ObservedRuleStatus`, and `CompensatedRuleRemoved`.
#[test]
fn derive_output_form_gates_rule_admission_and_delegates_inheritance() {
    // Arrange
    let decl = build_linux_firewall_declaration(LinuxFirewallDeclarationOverrides::default());
    let base = sample_linux_base(
        FirewallIdentifier::Linux,
        FirewallPortSelectionMode::ExplicitPort,
        FirewallPrivilegeScope::ElevatedSystemRule,
    );
    let unaccepted_macos = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base: sample_linux_base(
            FirewallIdentifier::Macos,
            FirewallPortSelectionMode::ExplicitPort,
            FirewallPrivilegeScope::ElevatedSystemRule,
        ),
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let apply_form = FirewallRuleFormDescriptor::ApplyConsentedRule {
        base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let query_form = FirewallRuleFormDescriptor::QueryRuleState {
        base,
        consent_policy: FirewallConsentPolicy::Prompt,
    };
    let compensate_form = FirewallRuleFormDescriptor::CompensateRule {
        base,
        consent_policy: FirewallConsentPolicy::Prompt,
    };
    let finalize_form = FirewallRuleFormDescriptor::FinalizeProvisionalRule {
        base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let compensable = FirewallStageEffectMode::IrreversibleMutation {
        finality_mode: FirewallFinalityMode::Compensable,
    };
    let resumable = FirewallStageEffectMode::IrreversibleMutation {
        finality_mode: FirewallFinalityMode::Resumable,
    };

    // Act
    let unaccepted_res = decl.derive_output_form(unaccepted_macos, compensable);
    let incompatible_res = decl.derive_output_form(query_form, compensable);
    let provisional_res = decl.derive_output_form(apply_form, compensable);
    let committed_apply_res = decl.derive_output_form(apply_form, resumable);
    let committed_finalize_res = decl.derive_output_form(finalize_form, compensable);
    let observed_res =
        decl.derive_output_form(query_form, FirewallStageEffectMode::ReadOnlyInspection);
    let compensated_res = decl.derive_output_form(compensate_form, resumable);

    // Assert
    assert_eq!(
        unaccepted_res,
        Err(LinuxFirewallDeclarationError::RuleFormNotAccepted {
            operation: FirewallOperationKind::ApplyRule,
            platform: FirewallIdentifier::Macos,
        })
    );
    assert_eq!(
        incompatible_res,
        Err(LinuxFirewallDeclarationError::FirewallDeclaration(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::QueryRule,
                effect_mode: compensable,
            }
        ))
    );
    assert_eq!(
        provisional_res,
        Ok(FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        })
    );
    assert_eq!(
        committed_apply_res,
        Ok(FirewallOutputFormDescriptor::CommittedRuleActive {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        })
    );
    assert_eq!(
        committed_finalize_res,
        Ok(FirewallOutputFormDescriptor::CommittedRuleActive {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        })
    );
    assert_eq!(
        observed_res,
        Ok(FirewallOutputFormDescriptor::ObservedRuleStatus {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        })
    );
    assert_eq!(
        compensated_res,
        Ok(FirewallOutputFormDescriptor::CompensatedRuleRemoved {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        })
    );
} // derive_output_form_gates_rule_admission_and_delegates_inheritance
