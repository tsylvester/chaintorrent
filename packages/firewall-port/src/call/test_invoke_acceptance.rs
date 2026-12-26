//! Unit tests for [`super::invoke_firewall`] Fresh `ReceiptCheck` composition-acceptance refusals across receipt slots with intact single-use nonce recovery.

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::swarm_locators::{Ipv4PeerEndpointOverrides, build_ipv4_peer_endpoint};

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallActiveConsentPolicy, FirewallConsentPolicy,
    FirewallFinalityMode, FirewallIdentifier, FirewallInterfaceScope,
    FirewallInterfaceTargetConstructorParamsOverrides, FirewallInterfaceTargetKind,
    FirewallMemberDeclarationConstructorParamsOverrides,
    FirewallPortRangeConstructorParamsOverrides, FirewallPresenceNonce,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallPresenceSlotFormDescriptor,
    FirewallPrivilegeScope, FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStagePlanParamsConstructorParamsOverrides,
    MIN_UNPRIVILEGED_FIREWALL_PORT, build_firewall_interface_target,
    build_firewall_member_declaration, build_firewall_port_range, build_firewall_presence_nonce,
    build_firewall_rule_base_form, build_firewall_rule_spec, build_firewall_stage_plan_params,
};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use crate::port::{FirewallInputPartsOverrides, FirewallInvocationEnvelope, build_firewall_input};

use super::interface::{FirewallCallParams, FirewallCallPayload, FirewallPortHandle};
use super::invoke_firewall;
use super::mock::{
    FirewallCallDepsConstructorParamsOverrides, FirewallCallParamsOverrides,
    FirewallCallPayloadOverrides, FirewallRegisteredMemberParamsOverrides,
    build_firewall_call_deps, build_firewall_call_params, build_firewall_call_payload,
    build_firewall_registered_member,
};
use super::test_harness::{LocalTestFirewallPort, TestPortFaultMode, block_on_ready};

struct FreshAcceptanceRefusalCase {
    case_name: &'static str,
    params: FirewallCallParams,
    payload: FirewallCallPayload,
    expected_error: FirewallError,
    expected_recovered: Option<FirewallPresenceNonce>,
}

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CALL-FRESH-ACCEPTANCE-REFUSED@v2
/// Contract: invoke_firewall enforces ReceiptCheck admit_firewall_composition on Fresh envelopes, projecting SpecificIpv4 reachability, mapping refusals exhaustively to RuleSpec, PresenceAuthorization, or StagePlanParameters, and recovering unconsumed FirewallPresenceNonce.
/// Arrange: restricted Linux member declaration (accepting only Nonce32, Compensable finality, ports 6881..=6900, All/ExplicitPort), plus payloads violating PresenceAuthorization (Nonce64), StagePlanParameters (privileged port < 1024 and outside-envelope port 7000), and RuleSpec (SpecificEndpoint).
/// Act: call invoke_firewall for each violation row.
/// Assert: each refusal equals the exact expected whole FirewallError at its FirewallReceiptSlot, extracts the exact unconsumed FirewallPresenceNonce intact, and never invokes the underlying port.
#[test]
fn invoke_firewall_refuses_fresh_acceptance_violations_across_receipt_slots() {
    // Arrange
    let base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        platform: Some(FirewallIdentifier::Linux),
        interface_scope: Some(FirewallInterfaceScope::All),
        ..Default::default()
    });
    let declaration =
        build_firewall_member_declaration(FirewallMemberDeclarationConstructorParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            accepted_rule_forms: Some(BTreeSet::from([
                FirewallRuleFormDescriptor::ApplyConsentedRule {
                    base,
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                },
                FirewallRuleFormDescriptor::CompensateRule {
                    base,
                    consent_policy: FirewallConsentPolicy::Prompt,
                },
                FirewallRuleFormDescriptor::FinalizeProvisionalRule {
                    base,
                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                },
            ])),
            accepted_presence_forms: Some(BTreeSet::from([
                FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
            ])),
            admitted_port_envelope: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(6_881),
                    end_port: Some(6_900),
                },
            )),
            max_explicit_range_ports: Some(20),
            supported_finality_modes: Some(BTreeSet::from([FirewallFinalityMode::Compensable])),
            ..Default::default()
        });
    let port_impl =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let handle: FirewallPortHandle = port_impl.clone();
    let member = build_firewall_registered_member(
        handle,
        FirewallRegisteredMemberParamsOverrides {
            declaration: Some(declaration),
        },
    );
    let deps = build_firewall_call_deps(
        BTreeMap::from([(FirewallIdentifier::Linux, member)]),
        FirewallCallDepsConstructorParamsOverrides,
    );
    let priv_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(MIN_UNPRIVILEGED_FIREWALL_PORT.saturating_sub(1)),
        end_port: Some(MIN_UNPRIVILEGED_FIREWALL_PORT.saturating_sub(1)),
    });
    let outside_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(7_000),
        end_port: Some(7_000),
    });
    let specific_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(6_881),
        end_port: Some(6_881),
    });
    let specific_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        interface_scope: Some(FirewallInterfaceScope::SpecificEndpoint),
        ..Default::default()
    });
    let cases = [
        FreshAcceptanceRefusalCase {
            case_name: "BRANCH-CALL-FRESH-ACCEPTANCE-REFUSED: unaccepted_presence_nonce64",
            params: build_firewall_call_params(FirewallCallParamsOverrides::default()),
            payload: build_firewall_call_payload(FirewallCallPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                slot_form: Some(
                                    FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
                                ),
                                nonce_bytes: Some(vec![0x64_u8; 64]),
                            },
                        ))),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
            expected_error: FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::PresenceAuthorization,
                    },
                    unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                        FirewallPresenceNonceConstructorParamsOverrides {
                            slot_form: Some(
                                FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
                            ),
                            nonce_bytes: Some(vec![0x64_u8; 64]),
                        },
                    )),
                },
            ),
            expected_recovered: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64),
                    nonce_bytes: Some(vec![0x64_u8; 64]),
                },
            )),
        },
        FreshAcceptanceRefusalCase {
            case_name: "BRANCH-CALL-FRESH-ACCEPTANCE-REFUSED: privileged_port_unprivileged_scope",
            params: build_firewall_call_params(FirewallCallParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        port_range: Some(priv_range),
                        privilege_scope: Some(
                            FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            payload: build_firewall_call_payload(FirewallCallPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        rule_spec: Some(build_firewall_rule_spec(
                            FirewallRuleSpecConstructorParamsOverrides {
                                port_range: Some(priv_range),
                                ..Default::default()
                            },
                        )),
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0x41_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            expected_error: FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::StagePlanParameters,
                    },
                    unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                        FirewallPresenceNonceConstructorParamsOverrides {
                            nonce_bytes: Some(vec![0x41_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_recovered: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![0x41_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
        },
        FreshAcceptanceRefusalCase {
            case_name: "BRANCH-CALL-FRESH-ACCEPTANCE-REFUSED: port_outside_member_envelope",
            params: build_firewall_call_params(FirewallCallParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        port_range: Some(outside_range),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            payload: build_firewall_call_payload(FirewallCallPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        rule_spec: Some(build_firewall_rule_spec(
                            FirewallRuleSpecConstructorParamsOverrides {
                                port_range: Some(outside_range),
                                ..Default::default()
                            },
                        )),
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0x42_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            expected_error: FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::StagePlanParameters,
                    },
                    unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                        FirewallPresenceNonceConstructorParamsOverrides {
                            nonce_bytes: Some(vec![0x42_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_recovered: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![0x42_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
        },
        FreshAcceptanceRefusalCase {
            case_name: "BRANCH-CALL-FRESH-ACCEPTANCE-REFUSED: unaccepted_specific_endpoint_rule",
            params: build_firewall_call_params(FirewallCallParamsOverrides {
                plan_params: Some(build_firewall_stage_plan_params(
                    FirewallStagePlanParamsConstructorParamsOverrides {
                        interface_scope: Some(FirewallInterfaceScope::SpecificEndpoint),
                        port_range: Some(specific_range),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            payload: build_firewall_call_payload(FirewallCallPayloadOverrides {
                envelope: Some(FirewallInvocationEnvelope::Fresh(build_firewall_input(
                    FirewallInputPartsOverrides {
                        rule_spec: Some(build_firewall_rule_spec(
                            FirewallRuleSpecConstructorParamsOverrides {
                                rule_form: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
                                    base: specific_base,
                                    consent_policy: FirewallActiveConsentPolicy::Prompt,
                                }),
                                port_range: Some(specific_range),
                                interface_target: Some(build_firewall_interface_target(
                                    FirewallInterfaceTargetConstructorParamsOverrides {
                                        target: Some(FirewallInterfaceTargetKind::SpecificIpv4(
                                            build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides {
                                                octets: Some([127, 0, 0, 1]),
                                                port: Some(6_881),
                                            }),
                                        )),
                                    },
                                )),
                                ..Default::default()
                            },
                        )),
                        presence_authorization: Some(Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0x43_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            expected_error: FirewallError::from_pre_effect_refusal(
                FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::RuleSpec,
                    },
                    unconsumed_presence_nonce: Some(build_firewall_presence_nonce(
                        FirewallPresenceNonceConstructorParamsOverrides {
                            nonce_bytes: Some(vec![0x43_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_recovered: Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(vec![0x43_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
        },
    ];

    for case in cases {
        // Act
        let err = block_on_ready(invoke_firewall(&deps, case.params, case.payload))
            .expect_err(case.case_name);

        // Assert
        assert_eq!(err, case.expected_error, "case {}", case.case_name);
        assert_eq!(
            err.into_unconsumed_presence_nonce(),
            case.expected_recovered,
            "case {}",
            case.case_name
        );
    }
    assert_eq!(port_impl.invoke_count(), 0);
} // invoke_firewall_refuses_fresh_acceptance_violations_across_receipt_slots
