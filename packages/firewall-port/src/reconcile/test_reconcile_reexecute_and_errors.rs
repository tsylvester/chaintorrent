//! Unit tests covering reclaimed-lease re-execution failure paths and single-use recovery on definitive refusal for [`super::reconcile_firewall`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind, build_fencing_token,
    build_stage_idempotency_key,
};

use crate::declaration::{
    FirewallActivePresenceForm, FirewallIdentifier,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallPresenceSlotFormDescriptor,
    FirewallRuleAppliedStatus, FirewallRuleSpecConstructorParamsOverrides,
    build_firewall_presence_nonce, build_firewall_rule_spec,
};
use crate::error::{
    FirewallError, FirewallPostCustodyDisposition, FirewallPostCustodyMemberParams,
    FirewallPreEffectDisposition, FirewallPreEffectMemberParams, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot, SampleFirewallMemberError,
    SampleFirewallMemberErrorOverrides, build_boxed_firewall_member_error,
    build_sample_firewall_member_error,
};

use super::super::{
    FirewallEscalationDisposition, FirewallReconcileError, FirewallReconcileMemberParamsOverrides,
    FirewallSettledPortFailure, FirewallUnsettledPortFailure,
    ReconcileFirewallDepsConstructorParamsOverrides, ReconcileFirewallParamsOverrides,
    ReconcileFirewallPayloadOverrides, build_firewall_reconcile_member,
    build_reconcile_firewall_deps, build_reconcile_firewall_params,
    build_reconcile_firewall_payload, reconcile_firewall,
};
use super::test_harness::{
    LocalReconcileFirewallPort, QueryBehavior, ReexecBehavior, block_on_ready,
};
use super::test_store_harness::seed_stage_lease;

/// Covers: XA-03@v2, SI-19@v2, ST-06@v2, BRANCH-RECONCILE-REEXECUTE-DEFINITIVE-REFUSAL-SETTLED, BRANCH-RECONCILE-REEXECUTE-POST-EFFECT-FAILURE-SETTLED, BRANCH-RECONCILE-REEXECUTE-UNSETTLED-PORT-FAILURE, BRANCH-RECONCILE-ERROR-SINGLE-USE-RECOVERY
/// Contract: reclaimed re-execution returning ValueRefusal settles NoEffectObserved and recovers the exact custodied FirewallPresenceNonce by move while preserving opaque member downcasting; SettledPostEffectFailure settles RevertedOnServiceState with zero recovery; PreEffectFailure and AmbiguousInFlightFailure remain unsettled with RetryAfterLapse and EscalateToOperator respectively.
/// Arrange: five lapsed stages paired with definitive member refusal, definitive family refusal, post-effect failure, pre-effect failure, and ambiguous in-flight failure.
/// Act: invoke reconcile_firewall on each case, inspect whole outer equality, escalation_disposition, downcast_member_source, and into_unconsumed_presence_nonce.
/// Assert: every case matches whole expected FirewallReconcileError and downcasted SampleFirewallMemberError; definitive refusals yield constant-time equal 32-byte FirewallPresenceNonce; post-effect, pre-effect, and ambiguous yield None.
#[test]
fn reconcile_reexecutes_and_handles_definitive_refusal_post_effect_and_unsettled_failures() {
    // Arrange
    let spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let reclaimed_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let seeded_member_refusal = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x7E,
        None,
        None,
        true,
    );
    let member_refusal_deps = build_reconcile_firewall_deps(
        seeded_member_refusal.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::ReturnDefinitiveMemberRefusal {
                        reason_code: 403,
                        label: "operator_denied_prompt".to_owned(),
                    },
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_family_refusal = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x6B,
        None,
        None,
        true,
    );
    let family_refusal_deps = build_reconcile_firewall_deps(
        seeded_family_refusal.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::ReturnDefinitiveFamilyRefusal(FirewallReceiptSlot::RuleSpec),
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_post = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let post_deps = build_reconcile_firewall_deps(
        seeded_post.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::ReturnPostEffectFailure {
                        reason_code: 500,
                        label: "rule_write_corrupted".to_owned(),
                    },
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_pre = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let pre_deps = build_reconcile_firewall_deps(
        seeded_pre.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::ReturnPreEffectFailure {
                        reason_code: 503,
                        label: "transient_ipc".to_owned(),
                    },
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_amb = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let amb_deps = build_reconcile_firewall_deps(
        seeded_amb.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::ReturnAmbiguousFailure {
                        reason_code: 504,
                        label: "timeout_mid_commit".to_owned(),
                    },
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    // Act
    let def_member_err = block_on_ready(reconcile_firewall(
        &member_refusal_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_member_refusal.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("definitive refusal must return DefinitiveRefusalSettled");
    let def_family_err = block_on_ready(reconcile_firewall(
        &family_refusal_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_family_refusal.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("family refusal must return DefinitiveRefusalSettled");
    let post_err = block_on_ready(reconcile_firewall(
        &post_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_post.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("post-effect failure must settle");
    let pre_err = block_on_ready(reconcile_firewall(
        &pre_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_pre.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("pre-effect failure remains unsettled");
    let amb_err = block_on_ready(reconcile_firewall(
        &amb_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_amb.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec),
            ..Default::default()
        }),
    ))
    .expect_err("ambiguous failure remains unsettled");

    // Assert
    let expected_settled_at = stage_key
        .issued_at_unix_millis()
        .saturating_add(
            seeded_member_refusal
                .store_plan_params
                .timing_policy()
                .lease_duration_millis(),
        )
        .saturating_add(1_000);
    let expected_retention = expected_settled_at.saturating_add(
        seeded_member_refusal
            .store_plan_params
            .timing_policy()
            .retention_duration_millis(),
    );
    let expected_nonce_7e_for_outer =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0x7E_u8; 32]),
        });
    let expected_nonce_7e =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0x7E_u8; 32]),
        });
    assert_eq!(
        def_member_err.escalation_disposition(),
        FirewallEscalationDisposition::Clear
    );
    assert_eq!(
        def_member_err,
        FirewallReconcileError::DefinitiveRefusalSettled(Box::new(FirewallSettledPortFailure {
            port_error: FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                member_source: build_boxed_firewall_member_error(
                    SampleFirewallMemberErrorOverrides {
                        reason_code: Some(403),
                        detail_label: Some("operator_denied_prompt".to_owned()),
                    },
                ),
                unconsumed_presence_nonce: Some(expected_nonce_7e_for_outer),
            }),
            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            settled_fencing_token: reclaimed_token,
            settled_at_unix_millis: expected_settled_at,
            retention_expires_at_unix_millis: expected_retention,
        }))
    );
    let downcasted = def_member_err
        .firewall_error()
        .and_then(|fe| fe.downcast_member_source::<SampleFirewallMemberError>())
        .expect("opaque member source survives nonce reattachment");
    assert_eq!(
        downcasted,
        &build_sample_firewall_member_error(SampleFirewallMemberErrorOverrides {
            reason_code: Some(403),
            detail_label: Some("operator_denied_prompt".to_owned()),
        })
    );
    let recovered = def_member_err
        .into_unconsumed_presence_nonce()
        .expect("custodied presence nonce recovered by move");
    assert_eq!(recovered, expected_nonce_7e);

    let expected_nonce_6b_for_outer =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0x6B_u8; 32]),
        });
    let expected_nonce_6b =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0x6B_u8; 32]),
        });
    assert_eq!(
        def_family_err,
        FirewallReconcileError::DefinitiveRefusalSettled(Box::new(FirewallSettledPortFailure {
            port_error: FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                    slot: FirewallReceiptSlot::RuleSpec,
                },
                unconsumed_presence_nonce: Some(expected_nonce_6b_for_outer),
            }),
            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            settled_fencing_token: reclaimed_token,
            settled_at_unix_millis: expected_settled_at,
            retention_expires_at_unix_millis: expected_retention,
        }))
    );
    let family_recovered = def_family_err
        .into_unconsumed_presence_nonce()
        .expect("family refusal recovers presence nonce");
    assert_eq!(family_recovered, expected_nonce_6b);

    assert_eq!(
        post_err.escalation_disposition(),
        FirewallEscalationDisposition::EscalateToOperator
    );
    assert_eq!(
        post_err,
        FirewallReconcileError::PostEffectFailureSettled(Box::new(FirewallSettledPortFailure {
            port_error: FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                member_source: build_boxed_firewall_member_error(
                    SampleFirewallMemberErrorOverrides {
                        reason_code: Some(500),
                        detail_label: Some("rule_write_corrupted".to_owned()),
                    },
                ),
            }),
            observed_fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
            settled_fencing_token: reclaimed_token,
            settled_at_unix_millis: expected_settled_at,
            retention_expires_at_unix_millis: expected_retention,
        }))
    );
    assert_eq!(
        post_err
            .firewall_error()
            .and_then(|fe| fe.downcast_member_source::<SampleFirewallMemberError>()),
        Some(&build_sample_firewall_member_error(
            SampleFirewallMemberErrorOverrides {
                reason_code: Some(500),
                detail_label: Some("rule_write_corrupted".to_owned()),
            }
        ))
    );
    assert!(post_err.into_unconsumed_presence_nonce().is_none());

    assert_eq!(
        pre_err.escalation_disposition(),
        FirewallEscalationDisposition::RetryAfterLapse
    );
    assert_eq!(
        pre_err,
        FirewallReconcileError::UnsettledPortFailure(Box::new(FirewallUnsettledPortFailure {
            port_error: FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                member_source: build_boxed_firewall_member_error(
                    SampleFirewallMemberErrorOverrides {
                        reason_code: Some(503),
                        detail_label: Some("transient_ipc".to_owned()),
                    },
                ),
                unconsumed_presence_nonce: None,
            }),
            reclaimed_fencing_token: reclaimed_token,
            escalation_disposition: FirewallEscalationDisposition::RetryAfterLapse,
        }))
    );
    assert_eq!(
        pre_err
            .firewall_error()
            .and_then(|fe| fe.downcast_member_source::<SampleFirewallMemberError>()),
        Some(&build_sample_firewall_member_error(
            SampleFirewallMemberErrorOverrides {
                reason_code: Some(503),
                detail_label: Some("transient_ipc".to_owned()),
            }
        ))
    );
    assert!(pre_err.into_unconsumed_presence_nonce().is_none());

    assert_eq!(
        amb_err.escalation_disposition(),
        FirewallEscalationDisposition::EscalateToOperator
    );
    assert_eq!(
        amb_err,
        FirewallReconcileError::UnsettledPortFailure(Box::new(FirewallUnsettledPortFailure {
            port_error: FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                member_source: build_boxed_firewall_member_error(
                    SampleFirewallMemberErrorOverrides {
                        reason_code: Some(504),
                        detail_label: Some("timeout_mid_commit".to_owned()),
                    },
                ),
            }),
            reclaimed_fencing_token: reclaimed_token,
            escalation_disposition: FirewallEscalationDisposition::EscalateToOperator,
        }))
    );
    assert_eq!(
        amb_err
            .firewall_error()
            .and_then(|fe| fe.downcast_member_source::<SampleFirewallMemberError>()),
        Some(&build_sample_firewall_member_error(
            SampleFirewallMemberErrorOverrides {
                reason_code: Some(504),
                detail_label: Some("timeout_mid_commit".to_owned()),
            }
        ))
    );
    assert!(amb_err.into_unconsumed_presence_nonce().is_none());
} // reconcile_reexecutes_and_handles_definitive_refusal_post_effect_and_unsettled_failures
