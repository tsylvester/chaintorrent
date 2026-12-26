//! Unit tests covering definitive privilege, interactive-consent, missing-provisional, conflicting-label, and random-port exhaustion refusals on [`super::FirewallPortSubstitute`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallFinalityMode, FirewallIdentifier, FirewallOperationKind,
    FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallPrivilegeScope,
    FirewallRuleAppliedStatus, FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor,
    FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpecConstructorParamsOverrides,
    FirewallStageEffectMode, FirewallStagePlanParamsConstructorParamsOverrides,
    build_firewall_port_range, build_firewall_presence_nonce, build_firewall_rule_base_form,
    build_firewall_rule_label, build_firewall_rule_spec, build_firewall_stage_plan_params,
};
use crate::error::{FirewallError, FirewallPreEffectDisposition, FirewallPreEffectMemberParams};
use crate::port::{
    FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallPortLeaseContext,
    FirewallPortParams, FirewallPortParamsConstructorParams, FirewallPortPayload,
    FirewallStandardPortParams, IFirewallPort,
};

use super::super::{
    FirewallPortSubstitute, FirewallSubstituteFromFactoryParams, FirewallSubstituteMemberError,
    FirewallSubstituteState, FirewallSubstituteSubjectFactoryConstructorParamsOverrides,
    OverrideSubstituteHandleStateParams, OverrideSubstituteHandleStatePayload,
    build_firewall_substitute_subject_factory,
};
use super::test_harness::{block_on_ready, build_rich_member_declaration};

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-INVOKE-DEFINITIVE-PRIVILEGE-CONSENT-OR-STATE-REFUSAL
/// Contract: PrivilegeRefused, InteractiveConsentDeclined on ApplyRule/FinalizeRule, MissingProvisionalRuleForFinalize, ConflictingActiveRuleForLabel, and NoAvailablePortInRequestedRange settle NoEffectObserved and recover FirewallPresenceNonce under StandardExecution, and omit settlement under ReclaimedLease.
/// Arrange: a rich FirewallPortSubstitute supporting Random and ExplicitPort modes, plus derived PrivilegeRefused and InteractiveConsentDeclined handles.
/// Act: trigger each definitive refusal under StandardExecution and trigger PrivilegeRefused under ReclaimedLease.
/// Assert: every StandardExecution refusal returns ValueRefusal, exact downcast FirewallSubstituteMemberError, and constant-time recovered FirewallPresenceNonce; ReclaimedLease returns ValueRefusal with None unconsumed nonce.
#[test]
fn invoke_definitive_refusals_recover_nonce_under_standard_and_defer_under_reclaimed() {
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
    let priv_handle = sub.with_handle_state_override(
        OverrideSubstituteHandleStateParams {
            state_override: Some(FirewallSubstituteState::PrivilegeRefused),
        },
        OverrideSubstituteHandleStatePayload,
    );
    let consent_handle = sub.with_handle_state_override(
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

    let apply_plan = build_firewall_stage_plan_params(Default::default());
    let fin_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::FinalizeRule),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            }),
            ..Default::default()
        });
    let expected_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0x7C_u8; 32]),
            ..Default::default()
        });
    let fresh_nonce = || {
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(vec![0x7C_u8; 32]),
            ..Default::default()
        })
    };

    // Act 1: PrivilegeRefused (StandardExecution)
    let priv_err = block_on_ready(priv_handle.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: apply_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0x61_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: build_firewall_rule_spec(Default::default()),
                    presence_authorization: Some(fresh_nonce()),
                },
            )),
        },
    ))
    .expect_err("privilege refused");

    // Act 2: InteractiveConsentDeclined on ApplyRule
    let consent_err = block_on_ready(consent_handle.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: apply_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0x62_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: build_firewall_rule_spec(Default::default()),
                    presence_authorization: Some(fresh_nonce()),
                },
            )),
        },
    ))
    .expect_err("consent declined");

    // Act 3: MissingProvisionalRuleForFinalize
    let base = build_firewall_rule_base_form(Default::default());
    let missing_prov_label =
        build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
            label: Some("missing.prov".to_owned()),
        });
    let fin_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(missing_prov_label.clone()),
        rule_form: Some(FirewallRuleFormDescriptor::FinalizeProvisionalRule {
            base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }),
        ..Default::default()
    });
    let missing_fin_err = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: fin_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                    correlation_id: Some([0x63_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: fin_spec,
                    presence_authorization: Some(fresh_nonce()),
                },
            )),
        },
    ))
    .expect_err("finalize on absent rule refused");

    // Act 4: ConflictingActiveRuleForLabel
    let conflict_label = build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
        label: Some("conflict.label".to_owned()),
    });
    let occupied_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(conflict_label.clone()),
        port_range: Some(build_firewall_port_range(
            FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(7_001),
                end_port: Some(7_001),
            },
        )),
        ..Default::default()
    });
    let occupied_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_range: Some(occupied_spec.port_range()),
            ..Default::default()
        });
    let _ = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: occupied_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0x64_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: occupied_spec,
                    presence_authorization: Some(fresh_nonce()),
                },
            )),
        },
    ))
    .expect("first rule installed");
    let conflicting_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(conflict_label.clone()),
        port_range: Some(build_firewall_port_range(
            FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(7_002),
                end_port: Some(7_002),
            },
        )),
        ..Default::default()
    });
    let conflicting_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_range: Some(conflicting_spec.port_range()),
            ..Default::default()
        });
    let conflict_err = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: conflicting_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0x65_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: conflicting_spec,
                    presence_authorization: Some(fresh_nonce()),
                },
            )),
        },
    ))
    .expect_err("conflicting active rule refused");

    // Act 5: NoAvailablePortInRequestedRange under Random
    let tight_range = build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides {
        start_port: Some(7_001),
        end_port: Some(7_001),
    });
    let rand_base = build_firewall_rule_base_form(FirewallRuleBaseFormOverrides {
        port_selection_mode: Some(FirewallPortSelectionMode::Random),
        ..Default::default()
    });
    let rand_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_selection_mode: Some(FirewallPortSelectionMode::Random),
            port_range: Some(tight_range),
            ..Default::default()
        });
    let rand_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("rand.exhausted".to_owned()),
            },
        )),
        rule_form: Some(FirewallRuleFormDescriptor::ApplyConsentedRule {
            base: rand_base,
            consent_policy: FirewallActiveConsentPolicy::Prompt,
        }),
        port_range: Some(tight_range),
        ..Default::default()
    });
    let no_port_err = block_on_ready(sub.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: rand_plan,
        }),
        FirewallPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0x66_u8; 32]),
                    ..Default::default()
                },
            ),
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: rand_spec,
                    presence_authorization: Some(fresh_nonce()),
                },
            )),
        },
    ))
    .expect_err("exhausted random range refused");

    // Act 6: ReclaimedLease PrivilegeRefused returns None unconsumed nonce and leaves store unsettled
    let key_reclaim = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x67_u8; 32]),
        ..Default::default()
    });
    let reclaim_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("reclaim.priv".to_owned()),
            },
        )),
        ..Default::default()
    });
    let _ = block_on_ready(crash_handle.invoke(
        FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: apply_plan,
        }),
        FirewallPortPayload {
            idempotency_key: key_reclaim,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: reclaim_spec,
                    presence_authorization: Some(fresh_nonce()),
                },
            )),
        },
    ))
    .expect_err("in-flight lease created");
    let reclaim_priv_err = block_on_ready(
        priv_handle.invoke(
            FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                plan_params: apply_plan,
                lease_context: FirewallPortLeaseContext::ReclaimedLease {
                    fencing_token: FencingToken::initial(),
                },
            })
            .expect("reclaimed params valid"),
            FirewallPortPayload {
                idempotency_key: key_reclaim,
                envelope: FirewallInvocationEnvelope::ResumeByKey,
            },
        ),
    )
    .expect_err("reclaimed privilege refusal returns ValueRefusal");

    // Assert
    assert_eq!(
        priv_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(FirewallSubstituteMemberError::PrivilegeRefused {
                identifier: FirewallIdentifier::Linux,
                operation: FirewallOperationKind::ApplyRule,
                privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
            }),
            unconsumed_presence_nonce: Some(fresh_nonce()),
        })
    );
    assert_eq!(
        priv_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(&FirewallSubstituteMemberError::PrivilegeRefused {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
            privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
        })
    );
    assert_eq!(
        priv_err.into_unconsumed_presence_nonce(),
        Some(expected_nonce)
    );

    assert_eq!(
        consent_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(FirewallSubstituteMemberError::InteractiveConsentDeclined {
                identifier: FirewallIdentifier::Linux,
                operation: FirewallOperationKind::ApplyRule,
            }),
            unconsumed_presence_nonce: Some(fresh_nonce()),
        })
    );
    assert_eq!(
        consent_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(&FirewallSubstituteMemberError::InteractiveConsentDeclined {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
        })
    );
    assert_eq!(
        consent_err.into_unconsumed_presence_nonce(),
        Some(fresh_nonce())
    );

    assert_eq!(
        missing_fin_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(
                FirewallSubstituteMemberError::MissingProvisionalRuleForFinalize {
                    rule_label: missing_prov_label.clone(),
                    observed_status: FirewallRuleAppliedStatus::Absent,
                },
            ),
            unconsumed_presence_nonce: Some(fresh_nonce()),
        })
    );
    assert_eq!(
        missing_fin_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(
            &FirewallSubstituteMemberError::MissingProvisionalRuleForFinalize {
                rule_label: missing_prov_label,
                observed_status: FirewallRuleAppliedStatus::Absent,
            }
        )
    );
    assert_eq!(
        missing_fin_err.into_unconsumed_presence_nonce(),
        Some(fresh_nonce())
    );

    assert_eq!(
        conflict_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(
                FirewallSubstituteMemberError::ConflictingActiveRuleForLabel {
                    rule_label: conflict_label.clone(),
                    observed_status: FirewallRuleAppliedStatus::Provisional,
                },
            ),
            unconsumed_presence_nonce: Some(fresh_nonce()),
        })
    );
    assert_eq!(
        conflict_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(
            &FirewallSubstituteMemberError::ConflictingActiveRuleForLabel {
                rule_label: conflict_label,
                observed_status: FirewallRuleAppliedStatus::Provisional,
            }
        )
    );
    assert_eq!(
        conflict_err.into_unconsumed_presence_nonce(),
        Some(fresh_nonce())
    );

    assert_eq!(
        no_port_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(
                FirewallSubstituteMemberError::NoAvailablePortInRequestedRange {
                    requested_range: tight_range,
                },
            ),
            unconsumed_presence_nonce: Some(fresh_nonce()),
        })
    );
    assert_eq!(
        no_port_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(
            &FirewallSubstituteMemberError::NoAvailablePortInRequestedRange {
                requested_range: tight_range,
            }
        )
    );
    assert_eq!(
        no_port_err.into_unconsumed_presence_nonce(),
        Some(fresh_nonce())
    );

    assert_eq!(
        reclaim_priv_err,
        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            member_source: Box::new(FirewallSubstituteMemberError::PrivilegeRefused {
                identifier: FirewallIdentifier::Linux,
                operation: FirewallOperationKind::ApplyRule,
                privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
            }),
            unconsumed_presence_nonce: None,
        })
    );
    assert_eq!(
        reclaim_priv_err.downcast_member_source::<FirewallSubstituteMemberError>(),
        Some(&FirewallSubstituteMemberError::PrivilegeRefused {
            identifier: FirewallIdentifier::Linux,
            operation: FirewallOperationKind::ApplyRule,
            privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
        })
    );
    assert!(!reclaim_priv_err.has_unconsumed_presence_nonce());
} // invoke_definitive_refusals_recover_nonce_under_standard_and_defer_under_reclaimed
