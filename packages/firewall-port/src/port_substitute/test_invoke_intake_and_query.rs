//! Unit tests covering `IFirewallPort::invoke` intake, receipt decoding, daemon unavailability, and read-only `QueryRule` on [`super::FirewallPortSubstitute`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{FencingToken, build_stage_idempotency_key};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteState, TransitionSubstituteStateParams,
    TransitionSubstituteStatePayload,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, arb_malformed_principal_id,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallIdentifier, FirewallOperationKind,
    FirewallOutputFormDescriptor, FirewallPortMappingPolicy,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallRuleAppliedStatus,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_port_range,
    build_firewall_presence_nonce, build_firewall_rule_base_form, build_firewall_rule_spec,
    build_firewall_stage_plan_params,
};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectMemberParams,
    FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams, FirewallReceiptSlot,
};
use crate::port::{
    FirewallConsentTraceDisposition, FirewallInput, FirewallInputParts, FirewallInvocationEnvelope,
    FirewallPortMappingStatus, FirewallPortParams, FirewallPortPayload, FirewallStandardPortParams,
    IFirewallPort,
};

use super::super::{
    FirewallPortSubstitute, FirewallPortSubstituteConstructorParamsOverrides,
    FirewallSubstituteFromFactoryParams, FirewallSubstituteMemberError, FirewallSubstituteState,
    FirewallSubstituteSubjectFactoryConstructorParamsOverrides,
    OverrideSubstituteHandleStateParams, OverrideSubstituteHandleStatePayload,
    SeedFirewallHostRuleParams, SeedFirewallHostRulePayload, build_firewall_port_substitute,
    build_firewall_substitute_subject_factory,
};
use super::test_harness::{
    CapturingTracingSubscriber, block_on_ready, build_rich_member_declaration,
    build_wired_store_substitute, with_captured_telemetry,
};

/// Covers: SI-19, ST-06, BRANCH-INVOKE-PAYLOAD-OR-COMPOSITION-REFUSED, BRANCH-INVOKE-RECEIPT-DECODE-REFUSED, BRANCH-INVOKE-OUTER-DAEMON-UNAVAILABLE
/// Contract: IFirewallPort::invoke refuses out-of-envelope/excessive-span plans (emitting setting-named tracing events), malformed PrincipalId receipts, and FirewallDaemonUnavailable while preserving single-use FirewallPresenceNonce by move.
/// Arrange: a FirewallPortSubstitute with bounded envelope 2000..=3000 and max explicit span 4, plus malformed PrincipalId and FirewallDaemonUnavailable handle override.
/// Act: invoke out-of-envelope ApplyRule, over-span ExplicitRange ApplyRule, malformed PrincipalId ApplyRule, and FirewallDaemonUnavailable ApplyRule under CapturingTracingSubscriber.
/// Assert: each returns exact FirewallDisposition, refusal detail or downcast FirewallSubstituteMemberError, constant-time equal recovered FirewallPresenceNonce, and expected tracing span/setting events.
#[test]
fn invoke_refuses_composition_bounds_corrupt_receipts_and_daemon_unavailable_with_nonce_recovery() {
    // Arrange
    let mut decl = build_rich_member_declaration(FirewallIdentifier::Linux);
    decl = crate::declaration::build_firewall_member_declaration(
        crate::declaration::FirewallMemberDeclarationConstructorParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            accepted_rule_forms: Some(decl.accepted_rule_forms().clone()),
            admitted_port_envelope: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(2_000),
                    end_port: Some(3_000),
                },
            )),
            max_explicit_range_ports: Some(4),
            ..Default::default()
        },
    );
    let factory = build_firewall_substitute_subject_factory(
        FirewallSubstituteSubjectFactoryConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        },
    );
    let sub = FirewallPortSubstitute::from_subject_factory(FirewallSubstituteFromFactoryParams {
        initial_unix_millis: NonZeroU64::new(1_700_000_000_000).expect("nonzero"),
        factory,
        initial_state: FirewallSubstituteState::Healthy,
    });
    let expected_nonce_a =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0xA1_u8; 32]),
            ..Default::default()
        });
    let outside_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(5_000),
        end_port: Some(5_000),
    });
    let outside_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_range: Some(outside_range),
            ..Default::default()
        });
    let outside_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        port_range: Some(outside_range),
        ..Default::default()
    });
    let over_span_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(2_100),
        end_port: Some(2_109),
    });
    let over_span_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_selection_mode: Some(FirewallPortSelectionMode::ExplicitRange),
            port_range: Some(over_span_range),
            ..Default::default()
        });
    let over_span_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        port_selection_mode: Some(FirewallPortSelectionMode::ExplicitRange),
        ..Default::default()
    });
    let over_span_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: over_span_base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }),
        port_range: Some(over_span_range),
        ..Default::default()
    });

    let valid_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(2_200),
        end_port: Some(2_200),
    });
    let valid_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_range: Some(valid_range),
            ..Default::default()
        });
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x44_u8; 32]),
    );
    let bad_principal = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("malformed principal generated")
        .current();
    let expected_principal_err = bad_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect_err("malformed principal fails receipt decode");
    let bad_principal_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        port_range: Some(valid_range),
        authorizing_principal: Some(bad_principal),
        ..Default::default()
    });
    let good_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        port_range: Some(valid_range),
        ..Default::default()
    });
    let daemon_down = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::FirewallDaemonUnavailable),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let subscriber = CapturingTracingSubscriber::default();

    // Act
    let env_err = with_captured_telemetry(&subscriber, || {
        block_on_ready(sub.invoke(
            FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                plan_params: outside_plan,
            }),
            FirewallPortPayload {
                idempotency_key: build_stage_idempotency_key(Default::default()),
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: outside_spec,
                        presence_authorization: Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0xA1_u8; 32]),
                                ..Default::default()
                            },
                        )),
                    },
                )),
            },
        ))
    })
    .expect_err("outside envelope refused");

    let span_err = with_captured_telemetry(&subscriber, || {
        block_on_ready(sub.invoke(
            FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                plan_params: over_span_plan,
            }),
            FirewallPortPayload {
                idempotency_key: build_stage_idempotency_key(Default::default()),
                envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                    FirewallInputParts {
                        rule_spec: over_span_spec,
                        presence_authorization: Some(build_firewall_presence_nonce(
                            FirewallPresenceNonceConstructorParamsOverrides {
                                nonce_bytes: Some(vec![0xA1_u8; 32]),
                                ..Default::default()
                            },
                        )),
                    },
                )),
            },
        ))
    })
    .expect_err("over-span explicit range refused");

    let resume_comp_err = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: outside_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(Default::default()),
            envelope: FirewallInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("ResumeByKey outside envelope refused");

    let receipt_err = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: valid_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(Default::default()),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: bad_principal_spec,
                    presence_authorization: Some(build_firewall_presence_nonce(
                        FirewallPresenceNonceConstructorParamsOverrides {
                            nonce_bytes: Some(vec![0xA1_u8; 32]),
                            ..Default::default()
                        },
                    )),
                },
            )),
        },
    ))
    .expect_err("malformed principal receipt refused");

    let daemon_err = block_on_ready(daemon_down.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: valid_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(Default::default()),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: good_spec,
                    presence_authorization: Some(build_firewall_presence_nonce(
                        FirewallPresenceNonceConstructorParamsOverrides {
                            nonce_bytes: Some(vec![0xA1_u8; 32]),
                            ..Default::default()
                        },
                    )),
                },
            )),
        },
    ))
    .expect_err("daemon unavailable refused");

    // Assert
    let expected_nonce_copy = || {
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0xA1_u8; 32]),
            ..Default::default()
        })
    };
    assert_eq!(
        env_err,
        FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::StagePlanParameters,
            },
            unconsumed_presence_nonce: Some(expected_nonce_copy()),
        })
    );
    assert_eq!(
        env_err.into_unconsumed_presence_nonce(),
        Some(expected_nonce_a)
    );
    assert_eq!(
        span_err,
        FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::StagePlanParameters,
            },
            unconsumed_presence_nonce: Some(expected_nonce_copy()),
        })
    );
    assert_eq!(
        span_err.into_unconsumed_presence_nonce(),
        Some(expected_nonce_copy())
    );
    assert_eq!(
        resume_comp_err,
        FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::StagePlanParameters,
            },
            unconsumed_presence_nonce: None,
        })
    );
    assert_eq!(
        receipt_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(FirewallSubstituteMemberError::InvalidPrincipalReceipt(
                Box::new(expected_principal_err.clone()),
            )),
            unconsumed_presence_nonce: Some(expected_nonce_copy()),
        })
    );
    assert_eq!(
        receipt_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(&FirewallSubstituteMemberError::InvalidPrincipalReceipt(
            Box::new(expected_principal_err),
        ))
    );
    assert_eq!(
        receipt_err.into_unconsumed_presence_nonce(),
        Some(expected_nonce_copy())
    );
    assert_eq!(
        daemon_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::PreEffectFailure,
            member_source: Box::new(FirewallSubstituteMemberError::FirewallDaemonUnavailable {
                identifier: FirewallIdentifier::Linux,
                operation: FirewallOperationKind::ApplyRule,
            }),
            unconsumed_presence_nonce: Some(expected_nonce_copy()),
        })
    );
    assert_eq!(
        daemon_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(&FirewallSubstituteMemberError::FirewallDaemonUnavailable {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
        })
    );
    assert_eq!(
        daemon_err.into_unconsumed_presence_nonce(),
        Some(expected_nonce_copy())
    );

    let spans = subscriber.spans.lock().expect("spans lock");
    let events = subscriber.events.lock().expect("events lock");
    assert!(spans.iter().any(|s| {
        s.name == "firewall_port.port_substitute.invoke"
            && s.level == tracing::Level::INFO
            && s.fields.get("firewall_member").map(String::as_str) == Some("linux")
            && s.fields.get("idempotency_scope").map(String::as_str) == Some("stage_execution")
            && s.fields.contains_key("issued_at_unix_millis")
            && s.fields.contains_key("correlation_id")
            && s.fields.contains_key("stage_identity_digest")
    }));
    assert!(events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.fields.get("outcome").map(String::as_str) == Some("err")
            && e.fields.get("disposition").map(String::as_str) == Some("value_refusal")
            && e.fields.get("refusal_kind").map(String::as_str) == Some("receipt_form_refusal")
            && e.fields.contains_key("refusal_detail")
            && e.fields.contains_key("duration_millis")
    }));
    assert!(events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.fields.get("governed_setting").map(String::as_str)
                == Some("declaration.admitted_port_envelope")
    }));
    assert!(events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.fields.get("governed_setting").map(String::as_str)
                == Some("declaration.max_explicit_range_ports")
    }));
} // invoke_refuses_composition_bounds_corrupt_receipts_and_daemon_unavailable_with_nonce_recovery

/// Covers: SI-19, ST-06, BRANCH-INVOKE-READ-ONLY-QUERY
/// Contract: Read-only QueryRule inspects stored rules synchronously with zero idempotency-store calls, returning Absent for unseen rules and conformant port-mapping status across On/Off and PortMappingGatewayUnavailable.
/// Arrange: a FirewallPortSubstitute backed by a PreCustodyUnavailable store substitute (proving zero store access), plus a seeded Provisional rule and a PortMappingGatewayUnavailable override handle.
/// Act: query an unseen rule, query the seeded rule under Healthy and PortMappingGatewayUnavailable, and query an Off-mapping rule.
/// Assert: all queries succeed with ObservedRuleStatus, ReadOnlyNoPrompt, settled_fencing_token == None, and exact expected applied/port-mapping statuses.
#[test]
fn invoke_read_only_query_inspects_rules_without_store_calls() {
    // Arrange
    let wired = build_wired_store_substitute(1_700_000_000_000);
    let _ = wired.store_substitute.transition_service_state(
        TransitionSubstituteStateParams {
            target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
        },
        TransitionSubstituteStatePayload,
    );
    let decl = build_rich_member_declaration(FirewallIdentifier::Linux);
    let sub = build_firewall_port_substitute(
        wired.store_deps,
        FirewallPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            store_plan_params: Some(wired.store_plan_params),
            ..Default::default()
        },
    );
    let query_plan_on =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::QueryRule),
            effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
            consent_policy: Some(FirewallConsentPolicy::Prompt),
            port_mapping: Some(FirewallPortMappingPolicy::On),
            ..Default::default()
        });
    let query_plan_off =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::QueryRule),
            effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
            consent_policy: Some(FirewallConsentPolicy::Prompt),
            port_mapping: Some(FirewallPortMappingPolicy::Off),
            ..Default::default()
        });
    let base_on = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default());
    let base_off = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        port_mapping: Some(FirewallPortMappingPolicy::Off),
        ..Default::default()
    });
    let apply_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let query_spec_on = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::QueryRuleState {
            base: base_on,
            consent_policy: FirewallConsentPolicy::Prompt,
        }),
        ..Default::default()
    });
    let query_spec_off = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(FirewallRuleFormDescriptor::QueryRuleState {
            base: base_off,
            consent_policy: FirewallConsentPolicy::Prompt,
        }),
        ..Default::default()
    });
    let fallback_handle = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::PortMappingGatewayUnavailable),
        },
        OverrideSubstituteHandleStatePayload,
    );

    // Act
    let unseen_out = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: query_plan_on,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(Default::default()),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: query_spec_on.clone(),
                    presence_authorization: None,
                },
            )),
        },
    ))
    .expect("unseen query succeeds without store");
    let _ = sub
        .seed_host_rule(
            SeedFirewallHostRuleParams {
                applied_status: FirewallRuleAppliedStatus::Provisional,
                port_mapping_status: FirewallPortMappingStatus::MappedActive,
                settled_fencing_token: Some(FencingToken::initial()),
            },
            SeedFirewallHostRulePayload {
                effective_port_range: apply_spec.port_range(),
                effective_interface_target: apply_spec.interface_target(),
                rule_spec: apply_spec,
            },
        )
        .expect("seeding provisional rule succeeds");
    let healthy_out = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: query_plan_on,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(Default::default()),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: query_spec_on.clone(),
                    presence_authorization: None,
                },
            )),
        },
    ))
    .expect("seeded healthy query succeeds");
    let fallback_out = block_on_ready(fallback_handle.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: query_plan_on,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(Default::default()),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: query_spec_on,
                    presence_authorization: None,
                },
            )),
        },
    ))
    .expect("fallback query succeeds");
    let off_out = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: query_plan_off,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(Default::default()),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: query_spec_off,
                    presence_authorization: None,
                },
            )),
        },
    ))
    .expect("off-mapping query succeeds");

    // Assert
    for out in [&unseen_out, &healthy_out, &fallback_out, &off_out] {
        assert!(matches!(
            out.output_form(),
            FirewallOutputFormDescriptor::ObservedRuleStatus { .. }
        ));
        assert_eq!(
            out.consent_trace_disposition(),
            FirewallConsentTraceDisposition::ReadOnlyNoPrompt
        );
        assert_eq!(out.settled_fencing_token(), None);
    }
    assert_eq!(
        unseen_out.applied_status(),
        FirewallRuleAppliedStatus::Absent
    );
    assert_eq!(
        unseen_out.port_mapping_status(),
        FirewallPortMappingStatus::Unmapped
    );
    assert_eq!(
        healthy_out.applied_status(),
        FirewallRuleAppliedStatus::Provisional
    );
    assert_eq!(
        healthy_out.port_mapping_status(),
        FirewallPortMappingStatus::MappedActive
    );
    assert_eq!(
        fallback_out.applied_status(),
        FirewallRuleAppliedStatus::Provisional
    );
    assert_eq!(
        fallback_out.port_mapping_status(),
        FirewallPortMappingStatus::UnavailableFallback
    );
    assert_eq!(
        off_out.applied_status(),
        FirewallRuleAppliedStatus::Provisional
    );
    assert_eq!(
        off_out.port_mapping_status(),
        FirewallPortMappingStatus::NotRequested
    );
} // invoke_read_only_query_inspects_rules_without_store_calls
