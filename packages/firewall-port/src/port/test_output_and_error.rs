//! Unit tests for [`FirewallOutput`] construction, getters, and input conformity verification.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode, build_fencing_token,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_evm_bytes20_principal_view,
    build_principal_id,
};
use protocol_products::swarm_locators::{
    Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, build_ipv4_peer_endpoint,
    build_ipv6_peer_endpoint,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallDeclarationError,
    FirewallFinalityMode, FirewallInterfaceScope,
    FirewallInterfaceTargetConstructorParamsOverrides, FirewallInterfaceTargetKind,
    FirewallOperationKind, FirewallOutputFormDescriptor, FirewallOutputSlot,
    FirewallPortMappingPolicy, FirewallPortRangeConstructorParamsOverrides,
    FirewallPortSelectionMode, FirewallRuleAppliedStatus, FirewallRuleBaseFormOverrides,
    FirewallRuleFormDescriptor, FirewallRuleLabelConstructorParamsOverrides,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStageEffectMode,
    MAX_EXPLICIT_FIREWALL_PORT_SPAN, build_firewall_interface_target, build_firewall_port_range,
    build_firewall_rule_base_form, build_firewall_rule_label, build_firewall_rule_spec,
};

use super::interface::{
    FirewallConsentTraceDisposition, FirewallOutput, FirewallPortConstructionError,
    FirewallPortMappingStatus,
};
use super::mock::{
    FirewallOutputConstructorParamsOverrides, FirewallOutputVerifyParamsOverrides,
    build_firewall_output, build_firewall_output_constructor_params,
    build_firewall_output_verify_params,
};

/// Covers: SI-19, ST-06, BRANCH-OUTPUT-APPLIED-STATUS-MISMATCH, BRANCH-OUTPUT-READ-ONLY-FENCING-TOKEN-REFUSED, BRANCH-OUTPUT-MUTATION-MISSING-FENCING-TOKEN, BRANCH-OUTPUT-INTERFACE-SCOPE-MISMATCH, BRANCH-OUTPUT-PORT-SELECTION-MODE-MISMATCH, BRANCH-OUTPUT-SPECIFIC-PORT-OUTSIDE-EFFECTIVE-RANGE, BRANCH-OUTPUT-PORT-MAPPING-STATUS-MISMATCH, BRANCH-OUTPUT-CONSENT-TRACE-DISPOSITION-MISMATCH, BRANCH-OUTPUT-PRINCIPAL-FORM-MISMATCH, BRANCH-OUTPUT-TRY-NEW-VALID
/// Contract: FirewallOutput::try_new validates applied status, fencing-token presence, interface scope, port-selection span, specific-endpoint port containment, port-mapping status, consent-trace disposition, and principal form, exposing exact getters and RuleOutcome/PublicMultiUse slot metadata on success.
/// Arrange: valid default mutating and read-only outputs plus nine refusal parameter sets, one per try_new refusal branch.
/// Act: call FirewallOutput::try_new on every refusal case and inspect all getters on valid outputs.
/// Assert: every refusal returns its exact FirewallPortConstructionError variant, and valid outputs return exact getter values, RuleOutcome, and PublicMultiUse.
#[test]
fn firewall_output_try_new_enforces_all_invariants_and_exposes_getters() {
    // Arrange
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let provisional_form = FirewallOutputFormDescriptor::ProvisionalRuleApplied {
        base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let observed_form = FirewallOutputFormDescriptor::ObservedRuleStatus {
        base,
        consent_policy: FirewallConsentPolicy::Prompt,
    };
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });
    let specific_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        interface_scope: Some(FirewallInterfaceScope::SpecificEndpoint),
        ..Default::default()
    });
    let specific_form = FirewallOutputFormDescriptor::ProvisionalRuleApplied {
        base: specific_base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let outside_endpoint =
        build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
            target: Some(FirewallInterfaceTargetKind::SpecificIpv4(
                build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                    octets: Some([127, 0, 0, 1]),
                    port: Some(7_000),
                }),
            )),
        });
    let range_6881 =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default());
    let wide_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881),
        end_port: Some(6_890),
    });
    let protocol_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });

    let refusal_cases = [
        (
            "BRANCH-OUTPUT-APPLIED-STATUS-MISMATCH",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(provisional_form),
                applied_status: Some(FirewallRuleAppliedStatus::CommittedActive),
                ..Default::default()
            }),
            FirewallPortConstructionError::AppliedStatusMismatch {
                output_form: provisional_form,
                expected_status: FirewallRuleAppliedStatus::Provisional,
                actual_status: FirewallRuleAppliedStatus::CommittedActive,
            },
        ),
        (
            "BRANCH-OUTPUT-READ-ONLY-FENCING-TOKEN-REFUSED",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(observed_form),
                settled_fencing_token: Some(Some(token)),
                ..Default::default()
            }),
            FirewallPortConstructionError::UnexpectedFencingTokenOnReadOnlyOutput {
                fencing_token: token,
            },
        ),
        (
            "BRANCH-OUTPUT-MUTATION-MISSING-FENCING-TOKEN",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(provisional_form),
                settled_fencing_token: Some(None),
                ..Default::default()
            }),
            FirewallPortConstructionError::MissingSettledFencingToken {
                output_form: provisional_form,
            },
        ),
        (
            "BRANCH-OUTPUT-INTERFACE-SCOPE-MISMATCH",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(provisional_form),
                effective_interface_target: Some(build_firewall_interface_target(
                    FirewallInterfaceTargetConstructorParamsOverrides {
                        target: Some(FirewallInterfaceTargetKind::LoopbackOnly),
                    },
                )),
                ..Default::default()
            }),
            FirewallPortConstructionError::OutputInterfaceScopeMismatch {
                expected_scope: FirewallInterfaceScope::All,
                actual_scope: FirewallInterfaceScope::Loopback,
            },
        ),
        (
            "BRANCH-OUTPUT-PORT-SELECTION-MODE-MISMATCH",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(provisional_form),
                effective_port_range: Some(wide_range),
                ..Default::default()
            }),
            FirewallPortConstructionError::Declaration(
                FirewallDeclarationError::PortRangeCountMismatchForSelectionMode {
                    mode: FirewallPortSelectionMode::ExplicitPort,
                    port_count: 10,
                    max_explicit_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
                },
            ),
        ),
        (
            "BRANCH-OUTPUT-SPECIFIC-PORT-OUTSIDE-EFFECTIVE-RANGE",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(specific_form),
                effective_port_range: Some(range_6881),
                effective_interface_target: Some(outside_endpoint),
                ..Default::default()
            }),
            FirewallPortConstructionError::SpecificEndpointPortOutsideEffectiveRange {
                endpoint_port: 7_000,
                effective_range: range_6881,
            },
        ),
        (
            "BRANCH-OUTPUT-PORT-MAPPING-STATUS-MISMATCH",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(provisional_form),
                port_mapping_status: Some(FirewallPortMappingStatus::NotRequested),
                ..Default::default()
            }),
            FirewallPortConstructionError::IncompatiblePortMappingStatus {
                policy: FirewallPortMappingPolicy::On,
                applied_status: FirewallRuleAppliedStatus::Provisional,
                status: FirewallPortMappingStatus::NotRequested,
            },
        ),
        (
            "BRANCH-OUTPUT-CONSENT-TRACE-DISPOSITION-MISMATCH",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(provisional_form),
                consent_trace_disposition: Some(
                    FirewallConsentTraceDisposition::PreConsentedApplied,
                ),
                ..Default::default()
            }),
            FirewallPortConstructionError::IncompatibleConsentTraceDisposition {
                output_form: provisional_form,
                disposition: FirewallConsentTraceDisposition::PreConsentedApplied,
            },
        ),
        (
            "BRANCH-OUTPUT-PRINCIPAL-FORM-MISMATCH",
            build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
                output_form: Some(provisional_form),
                authorizing_principal: Some(protocol_principal),
                ..Default::default()
            }),
            FirewallPortConstructionError::OutputPrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
    ];

    let valid_params =
        build_firewall_output_constructor_params(FirewallOutputConstructorParamsOverrides {
            settled_fencing_token: Some(Some(token)),
            ..Default::default()
        });
    let valid_observed = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        output_form: Some(observed_form),
        ..Default::default()
    });

    // Act
    let mut evaluated_refusals = Vec::with_capacity(refusal_cases.len());
    for (case_name, params, expected_err) in refusal_cases {
        evaluated_refusals.push((case_name, FirewallOutput::try_new(params), expected_err));
    }
    let built = FirewallOutput::try_new(valid_params.clone()).expect("valid output must construct");

    // Assert
    for (case_name, actual, expected_err) in evaluated_refusals {
        assert_eq!(
            actual,
            Err(expected_err),
            "{case_name}: unexpected try_new result"
        );
    }
    assert_eq!(built.rule_label(), &valid_params.rule_label);
    assert_eq!(built.output_form(), valid_params.output_form);
    assert_eq!(built.applied_status(), valid_params.applied_status);
    assert_eq!(
        built.effective_port_range(),
        valid_params.effective_port_range
    );
    assert_eq!(
        built.effective_interface_target(),
        valid_params.effective_interface_target
    );
    assert_eq!(
        built.port_mapping_status(),
        valid_params.port_mapping_status
    );
    assert_eq!(
        built.consent_trace_disposition(),
        valid_params.consent_trace_disposition
    );
    assert_eq!(
        built.authorizing_principal(),
        &valid_params.authorizing_principal
    );
    assert_eq!(built.settled_fencing_token(), Some(token));
    assert_eq!(built.output_slot(), FirewallOutputSlot::RuleOutcome);
    assert_eq!(
        built.output_slot_custody_mode(),
        OutputSlotCustodyMode::PublicMultiUse
    );
    assert_eq!(valid_observed.settled_fencing_token(), None);
} // firewall_output_try_new_enforces_all_invariants_and_exposes_getters

/// Covers: SI-19, ST-06, BRANCH-OUTPUT-VERIFY-DERIVE-FORM-REFUSAL, BRANCH-OUTPUT-VERIFY-FORM-MISMATCH, BRANCH-OUTPUT-VERIFY-RULE-LABEL-MISMATCH, BRANCH-OUTPUT-VERIFY-PRINCIPAL-MISMATCH, BRANCH-OUTPUT-VERIFY-PORT-RANGE-MISMATCH, BRANCH-OUTPUT-VERIFY-INTERFACE-TARGET-MISMATCH, BRANCH-OUTPUT-VERIFY-VALID
/// Contract: FirewallOutput::verify_against_input_spec validates output-form derivation, rule label, authorizing principal, effective port range (subset for Random, equality for Explicit), and effective interface target (exact for Explicit, matching category/family/octets for Random).
/// Arrange: aligned ExplicitPort and Random-mode SpecificIpv4/SpecificIpv6 outputs plus six refusal cases covering every verify_against_input_spec refusal branch.
/// Act: invoke output.verify_against_input_spec(params) across every valid and refusal scenario.
/// Assert: aligned ExplicitPort and Random-mode port-resolved outputs return Ok(expected_form), and every divergence returns its exact FirewallPortConstructionError variant.
#[test]
fn firewall_output_verify_against_input_spec_enforces_inheritance_and_bounds() {
    // Arrange
    let default_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let default_output = build_firewall_output(FirewallOutputConstructorParamsOverrides::default());
    let expected_default_form = default_output.output_form();

    let random_specific_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        port_selection_mode: Some(FirewallPortSelectionMode::Random),
        interface_scope: Some(FirewallInterfaceScope::SpecificEndpoint),
        ..Default::default()
    });
    let random_requested_range =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(12_000),
            end_port: Some(12_100),
        });
    let random_effective_range =
        build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
            start_port: Some(12_042),
            end_port: Some(12_042),
        });
    let random_requested_ipv4 =
        build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
            target: Some(FirewallInterfaceTargetKind::SpecificIpv4(
                build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                    octets: Some([127, 0, 0, 1]),
                    port: Some(12_000),
                }),
            )),
        });
    let random_resolved_ipv4 =
        build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
            target: Some(FirewallInterfaceTargetKind::SpecificIpv4(
                build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                    octets: Some([127, 0, 0, 1]),
                    port: Some(12_042),
                }),
            )),
        });
    let random_requested_ipv6 =
        build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
            target: Some(FirewallInterfaceTargetKind::SpecificIpv6(
                build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                    octets: Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    port: Some(12_000),
                }),
            )),
        });
    let random_resolved_ipv6 =
        build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
            target: Some(FirewallInterfaceTargetKind::SpecificIpv6(
                build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                    octets: Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    port: Some(12_042),
                }),
            )),
        });
    let random_different_ipv6 =
        build_firewall_interface_target(FirewallInterfaceTargetConstructorParamsOverrides {
            target: Some(FirewallInterfaceTargetKind::SpecificIpv6(
                build_ipv6_peer_endpoint(Ipv6PeerEndpointOverrides {
                    octets: Some([0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    port: Some(12_042),
                }),
            )),
        });
    let random_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: random_specific_base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }),
        port_range: Some(random_requested_range),
        interface_target: Some(random_requested_ipv4),
        ..Default::default()
    });
    let random_ipv6_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: random_specific_base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }),
        port_range: Some(random_requested_range),
        interface_target: Some(random_requested_ipv6),
        ..Default::default()
    });
    let random_output_form = FirewallOutputFormDescriptor::ProvisionalRuleApplied {
        base: random_specific_base,
        consent_policy: FirewallActiveConsentPolicy::Prompt,
    };
    let random_valid_output = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        output_form: Some(random_output_form),
        effective_port_range: Some(random_effective_range),
        effective_interface_target: Some(random_resolved_ipv4),
        ..Default::default()
    });
    let random_valid_ipv6_output =
        build_firewall_output(FirewallOutputConstructorParamsOverrides {
            output_form: Some(random_output_form),
            effective_port_range: Some(random_effective_range),
            effective_interface_target: Some(random_resolved_ipv6),
            ..Default::default()
        });
    let random_wrong_ipv6_octets_output =
        build_firewall_output(FirewallOutputConstructorParamsOverrides {
            output_form: Some(random_output_form),
            effective_port_range: Some(random_effective_range),
            effective_interface_target: Some(random_different_ipv6),
            ..Default::default()
        });
    let random_wrong_family_output =
        build_firewall_output(FirewallOutputConstructorParamsOverrides {
            output_form: Some(random_output_form),
            effective_port_range: Some(random_effective_range),
            effective_interface_target: Some(random_resolved_ipv6),
            ..Default::default()
        });

    let other_label = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
        label: Some("chaintorrent.other.rule".to_owned()),
    });
    let other_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x99_u8; 20]),
            }),
        )),
    });
    let other_port_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_882),
        end_port: Some(6_882),
    });

    // Act
    let valid_explicit =
        default_output.verify_against_input_spec(build_firewall_output_verify_params(
            &default_spec,
            FirewallOutputVerifyParamsOverrides::default(),
        ));
    let valid_random =
        random_valid_output.verify_against_input_spec(build_firewall_output_verify_params(
            &random_spec,
            FirewallOutputVerifyParamsOverrides::default(),
        ));
    let valid_random_ipv6 =
        random_valid_ipv6_output.verify_against_input_spec(build_firewall_output_verify_params(
            &random_ipv6_spec,
            FirewallOutputVerifyParamsOverrides::default(),
        ));
    let derive_err = default_output.verify_against_input_spec(build_firewall_output_verify_params(
        &default_spec,
        FirewallOutputVerifyParamsOverrides {
            effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
        },
    ));
    let form_mismatch_err =
        default_output.verify_against_input_spec(build_firewall_output_verify_params(
            &default_spec,
            FirewallOutputVerifyParamsOverrides {
                effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                    finality_mode: FirewallFinalityMode::Resumable,
                }),
            },
        ));
    let label_mismatch_err = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        rule_label: Some(other_label.clone()),
        ..Default::default()
    })
    .verify_against_input_spec(build_firewall_output_verify_params(
        &default_spec,
        FirewallOutputVerifyParamsOverrides::default(),
    ));
    let principal_mismatch_err = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        authorizing_principal: Some(other_principal.clone()),
        ..Default::default()
    })
    .verify_against_input_spec(build_firewall_output_verify_params(
        &default_spec,
        FirewallOutputVerifyParamsOverrides::default(),
    ));
    let range_mismatch_err = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        effective_port_range: Some(other_port_range),
        ..Default::default()
    })
    .verify_against_input_spec(build_firewall_output_verify_params(
        &default_spec,
        FirewallOutputVerifyParamsOverrides::default(),
    ));
    let ipv6_octet_mismatch_err = random_wrong_ipv6_octets_output.verify_against_input_spec(
        build_firewall_output_verify_params(
            &random_ipv6_spec,
            FirewallOutputVerifyParamsOverrides::default(),
        ),
    );
    let target_mismatch_err =
        random_wrong_family_output.verify_against_input_spec(build_firewall_output_verify_params(
            &random_spec,
            FirewallOutputVerifyParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(valid_explicit, Ok(expected_default_form));
    assert_eq!(valid_random, Ok(random_output_form));
    assert_eq!(valid_random_ipv6, Ok(random_output_form));
    assert_eq!(
        derive_err,
        Err(FirewallPortConstructionError::Declaration(
            FirewallDeclarationError::IncompatibleOperationAndEffectMode {
                operation: FirewallOperationKind::ApplyRule,
                effect_mode: FirewallStageEffectMode::ReadOnlyInspection,
            }
        ))
    );
    assert_eq!(
        form_mismatch_err,
        Err(FirewallPortConstructionError::OutputFormMismatch {
            expected_form: FirewallOutputFormDescriptor::CommittedRuleActive {
                base: default_spec.rule_form().base(),
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            },
            actual_form: expected_default_form,
        })
    );
    assert_eq!(
        label_mismatch_err,
        Err(FirewallPortConstructionError::OutputRuleLabelMismatch {
            expected_label: default_spec.rule_label().clone(),
            actual_label: other_label,
        })
    );
    assert_eq!(
        principal_mismatch_err,
        Err(
            FirewallPortConstructionError::OutputAuthorizingPrincipalMismatch {
                expected_principal: default_spec.authorizing_principal().clone(),
                actual_principal: other_principal,
            }
        )
    );
    assert_eq!(
        range_mismatch_err,
        Err(
            FirewallPortConstructionError::EffectivePortRangeOutsideRequested {
                selection_mode: FirewallPortSelectionMode::ExplicitPort,
                requested_range: default_spec.port_range(),
                effective_range: other_port_range,
            }
        )
    );
    assert_eq!(
        ipv6_octet_mismatch_err,
        Err(
            FirewallPortConstructionError::EffectiveInterfaceTargetMismatch {
                selection_mode: FirewallPortSelectionMode::Random,
                requested_target: random_requested_ipv6,
                effective_target: random_different_ipv6,
            }
        )
    );
    assert_eq!(
        target_mismatch_err,
        Err(
            FirewallPortConstructionError::EffectiveInterfaceTargetMismatch {
                selection_mode: FirewallPortSelectionMode::Random,
                requested_target: random_requested_ipv4,
                effective_target: random_resolved_ipv6,
            }
        )
    );
} // firewall_output_verify_against_input_spec_enforces_inheritance_and_bounds
