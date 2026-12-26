//! Unit tests covering successful `IFirewallPort::invoke` mutation commits across finality modes, port selection modes, NAT fallback, consent traces, and `ReclaimedLease` execution on [`super::FirewallPortSubstitute`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKeyNarrowing, build_stage_idempotency_key,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallConsentPolicy, FirewallFinalityMode, FirewallIdentifier,
    FirewallOperationKind, FirewallPortMappingPolicy, FirewallPortRangeConstructorParamsOverrides,
    FirewallPortSelectionMode, FirewallRuleAppliedStatus, FirewallRuleBaseFormOverrides,
    FirewallRuleFormDescriptor, FirewallRuleLabelConstructorParamsOverrides,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_port_range,
    build_firewall_presence_nonce, build_firewall_rule_base_form, build_firewall_rule_label,
    build_firewall_rule_spec, build_firewall_stage_plan_params,
};
use crate::port::{
    FirewallConsentTraceDisposition, FirewallInput, FirewallInputParts, FirewallInvocationEnvelope,
    FirewallPortLeaseContext, FirewallPortMappingStatus, FirewallPortParams,
    FirewallPortParamsConstructorParams, FirewallPortPayload, FirewallStandardPortParams,
    IFirewallPort,
};

use super::super::{
    FirewallPortSubstitute, FirewallSubstituteFromFactoryParams, FirewallSubstituteState,
    FirewallSubstituteSubjectFactoryConstructorParamsOverrides,
    OverrideSubstituteHandleStateParams, OverrideSubstituteHandleStatePayload,
    StageFirewallInFlightSpecParams, StageFirewallInFlightSpecPayload,
    build_firewall_substitute_subject_factory,
};
use super::test_harness::{block_on_ready, build_rich_member_declaration};

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-INVOKE-MUTATION-COMMIT-AND-SETTLE-SUCCESS@v2
/// Contract: ApplyRule (Compensable & Resumable, Random & ExplicitPort, Healthy & PortMappingGatewayUnavailable), FinalizeRule (PreConsentedApplied under Prompt), CompensateRule (including under InteractiveConsentDeclined), and ReclaimedLease execution commit host rules and settle accurately.
/// Arrange: a rich FirewallPortSubstitute plus derived PortMappingGatewayUnavailable and InteractiveConsentDeclined handles.
/// Act: execute Compensable Apply -> Finalize -> Compensate (under InteractiveConsentDeclined), Resumable Random Apply under PortMappingGatewayUnavailable, and ReclaimedLease Apply.
/// Assert: every call returns conformant FirewallOutput with exact applied_status, port_mapping_status, consent_trace_disposition, settled_fencing_token, and Random effective_port_range bounds.
#[test]
fn invoke_commits_mutations_across_finality_modes_port_modes_and_reclaimed_leases() {
    // Arrange
    let decl = build_rich_member_declaration(FirewallIdentifier::Linux);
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
    let gw_down = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::PortMappingGatewayUnavailable),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let consent_declined = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::InteractiveConsentDeclined),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let crash_handle = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation),
        },
        OverrideSubstituteHandleStatePayload,
    );

    let base = build_firewall_rule_base_form(Default::default());
    let label = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
        label: Some("lifecycle.main".to_owned()),
    });
    let apply_plan = build_firewall_stage_plan_params(Default::default());
    let fin_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::FinalizeRule),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            }),
            ..Default::default()
        });
    let comp_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::CompensateRule),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            }),
            ..Default::default()
        });
    let apply_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(label.clone()),
        ..Default::default()
    });
    let fin_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(label.clone()),
        rule_form: Some(FirewallRuleFormDescriptor::FinalizeProvisionalRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }),
        ..Default::default()
    });
    let comp_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(label),
        rule_form: Some(FirewallRuleFormDescriptor::CompensateRule {
            base,
            consent_policy: FirewallConsentPolicy::Prompt,
        }),
        ..Default::default()
    });

    // Act 1: Compensable Apply -> Finalize (PreConsentedApplied) -> Compensate under InteractiveConsentDeclined
    let apply_out = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: apply_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0x71_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: apply_spec,
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect("apply succeeds");
    let fin_out = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: fin_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                    correlation_id: Some([0x72_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: fin_spec,
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect("finalize succeeds");
    let comp_out = block_on_ready(consent_declined.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: comp_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                    correlation_id: Some([0x73_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: comp_spec,
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect("compensate succeeds under InteractiveConsentDeclined");

    // Act 2: Resumable Random Apply under PortMappingGatewayUnavailable
    let rand_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(8_100),
        end_port: Some(8_110),
    });
    let rand_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Resumable,
            }),
            port_selection_mode: Some(FirewallPortSelectionMode::Random),
            port_range: Some(rand_range),
            port_mapping: Some(FirewallPortMappingPolicy::On),
            ..Default::default()
        });
    let rand_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        port_selection_mode: Some(FirewallPortSelectionMode::Random),
        ..Default::default()
    });
    let rand_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("resumable.rand".to_owned()),
            },
        )),
        rule_form: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: rand_base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }),
        port_range: Some(rand_range),
        ..Default::default()
    });
    let res_out = block_on_ready(gw_down.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: rand_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0x74_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: rand_spec,
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect("resumable random apply succeeds with fallback");

    // Act 3: ReclaimedLease Apply commits host rule and leaves SettleStageOutcome to reconciler
    let key_reclaimed =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x75_u8; 32]),
            ..Default::default()
        });
    let exec_key_reclaimed = match key_reclaimed.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(k) => k,
        StageIdempotencyKeyNarrowing::SagaRun(_) => panic!("expected stage execution key"),
    };
    let reclaimed_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("reclaimed.exec".to_owned()),
            },
        )),
        ..Default::default()
    });
    let _ = block_on_ready(crash_handle.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: apply_plan,
        }),
        FirewallPortPayload {
            idempotency_key: key_reclaimed,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: reclaimed_spec.clone(),
                    presence_authorization: Some(build_firewall_presence_nonce(Default::default())),
                },
            )),
        },
    ))
    .expect_err("crash seeds in-flight lease");
    let _ = sub
        .stage_in_flight_spec(
            StageFirewallInFlightSpecParams {
                execution_key: exec_key_reclaimed,
            },
            StageFirewallInFlightSpecPayload {
                rule_spec: reclaimed_spec,
            },
        )
        .expect("re-staging succeeds");
    let reclaimed_out = block_on_ready(
        sub.invoke(
            FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                plan_params: apply_plan,
                lease_context: FirewallPortLeaseContext::ReclaimedLease {
                    fencing_token: FencingToken::initial(),
                },
            })
            .expect("reclaimed params valid"),
            FirewallPortPayload {
                idempotency_key: key_reclaimed,
                envelope: FirewallInvocationEnvelope::ResumeByKey,
            },
        ),
    )
    .expect("reclaimed execution succeeds");

    // Assert
    assert_eq!(
        apply_out.applied_status(),
        FirewallRuleAppliedStatus::Provisional
    );
    assert_eq!(
        apply_out.port_mapping_status(),
        FirewallPortMappingStatus::MappedActive
    );
    assert_eq!(
        apply_out.consent_trace_disposition(),
        FirewallConsentTraceDisposition::PromptShownAndApproved
    );
    assert_eq!(
        apply_out.settled_fencing_token(),
        Some(FencingToken::initial())
    );

    assert_eq!(
        fin_out.applied_status(),
        FirewallRuleAppliedStatus::CommittedActive
    );
    assert_eq!(
        fin_out.port_mapping_status(),
        FirewallPortMappingStatus::MappedActive
    );
    assert_eq!(
        fin_out.consent_trace_disposition(),
        FirewallConsentTraceDisposition::PreConsentedApplied
    );
    assert_eq!(
        fin_out.settled_fencing_token(),
        Some(FencingToken::initial())
    );

    assert_eq!(
        comp_out.applied_status(),
        FirewallRuleAppliedStatus::CompensatedRemoved
    );
    assert_eq!(
        comp_out.port_mapping_status(),
        FirewallPortMappingStatus::Unmapped
    );
    assert_eq!(
        comp_out.consent_trace_disposition(),
        FirewallConsentTraceDisposition::CompensationNoPrompt
    );
    assert_eq!(
        comp_out.settled_fencing_token(),
        Some(FencingToken::initial())
    );

    assert_eq!(
        res_out.applied_status(),
        FirewallRuleAppliedStatus::CommittedActive
    );
    assert_eq!(
        res_out.port_mapping_status(),
        FirewallPortMappingStatus::UnavailableFallback
    );
    assert_eq!(
        res_out.consent_trace_disposition(),
        FirewallConsentTraceDisposition::PromptShownAndApproved
    );
    assert_eq!(
        res_out.settled_fencing_token(),
        Some(FencingToken::initial())
    );
    assert_eq!(res_out.effective_port_range().port_count(), 1);
    assert!(res_out.effective_port_range().is_within(rand_range));

    assert_eq!(
        reclaimed_out.applied_status(),
        FirewallRuleAppliedStatus::Provisional
    );
    assert_eq!(
        reclaimed_out.port_mapping_status(),
        FirewallPortMappingStatus::MappedActive
    );
    assert_eq!(
        reclaimed_out.consent_trace_disposition(),
        FirewallConsentTraceDisposition::PromptShownAndApproved
    );
    assert_eq!(
        reclaimed_out.settled_fencing_token(),
        Some(FencingToken::initial())
    );
} // invoke_commits_mutations_across_finality_modes_port_modes_and_reclaimed_leases
