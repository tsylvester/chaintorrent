//! Unit tests covering host `QueryRule` errors, non-conformant query outputs, contradictory host state escalation, and observed-on-host settlement for [`super::reconcile_firewall`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, ObservedSettlementFactKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, arb_malformed_principal_id,
};

use crate::declaration::{
    FirewallActivePresenceForm, FirewallFinalityMode, FirewallIdentifier, FirewallOperationKind,
    FirewallRuleAppliedStatus, FirewallRuleLabelConstructorParamsOverrides,
    FirewallRuleSpecConstructorParamsOverrides, FirewallStageEffectMode,
    FirewallStagePlanParamsConstructorParamsOverrides, build_firewall_rule_label,
    build_firewall_rule_spec, build_firewall_stage_plan_params,
};
use crate::error::{
    FirewallError, FirewallPreEffectDisposition, FirewallPreEffectMemberParams,
    SampleFirewallMemberError, SampleFirewallMemberErrorOverrides,
    build_boxed_firewall_member_error, build_sample_firewall_member_error,
};
use crate::port::{
    FirewallOutputConstructorParamsOverrides, FirewallOutputDigestParams,
    FirewallPortConstructionError, build_firewall_output,
};

use super::super::{
    FirewallContradictoryStateDetail, FirewallEscalationDisposition, FirewallReconcileError,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    FirewallReconcileMemberParamsOverrides, FirewallReconciliationResolution,
    ReconcileFirewallDepsConstructorParamsOverrides, ReconcileFirewallParamsOverrides,
    ReconcileFirewallPayloadOverrides, build_firewall_reconcile_fingerprint_context,
    build_firewall_reconcile_member, build_reconcile_firewall_deps,
    build_reconcile_firewall_params, build_reconcile_firewall_payload, reconcile_firewall,
};
use super::test_harness::{
    LocalReconcileFirewallPort, QueryBehavior, ReexecBehavior, block_on_ready,
};
use super::test_store_harness::seed_stage_lease;

/// Covers: XA-03@v2, SI-19@v2, ST-06@v2, BRANCH-RECONCILE-HOST-QUERY-ERROR-OR-NONCONFORMANT, BRANCH-RECONCILE-CONTRADICTORY-HOST-STATE-SETTLED, BRANCH-RECONCILE-OBSERVED-ON-HOST-SETTLED@v2
/// Contract: reconcile_firewall surfaces host QueryRule failures and non-conformant query outputs without settling, settles contradictory host state (CommittedActive on Compensable ApplyRule; Absent on FinalizeRule) as ObservedServiceSettlement for operator escalation, and settles already-satisfied host state (Provisional on Compensable ApplyRule) as ObservedOnHost without re-mutating OS rules.
/// Arrange: lapsed stages paired with QueryBehavior::PreEffectError, NonConformantLabel, CorruptPrincipal, Status(CommittedActive) on Compensable ApplyRule, Status(Absent) on FinalizeRule, and Status(Provisional) on Compensable ApplyRule.
/// Act: invoke reconcile_firewall for every scenario.
/// Assert: query failures match whole expected outer and downcasted member errors leaving custody unsettled; contradictory states settle and match whole ContradictoryObservedRuleState(EscalateToOperator); observed-on-host returns ObservedOnHost with 0 reexec calls and exact output_digest.
#[test]
fn reconcile_handles_host_query_errors_contradictory_state_and_observed_on_host_settlement() {
    // Arrange
    let spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let reclaimed_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });

    let seeded_qerr = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let qerr_deps = build_reconcile_firewall_deps(
        seeded_qerr.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::PreEffectError {
                        reason_code: 503,
                        label: "netfilter_busy".to_owned(),
                    },
                    ReexecBehavior::SucceedMatchingSpec,
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_qbad = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let qbad_deps = build_reconcile_firewall_deps(
        seeded_qbad.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::NonConformantLabel,
                    ReexecBehavior::SucceedMatchingSpec,
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let bad_principal = {
        use proptest::strategy::{Strategy, ValueTree};
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x44_u8; 32]),
        );
        arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
            .new_tree(&mut runner)
            .expect("malformed principal draws")
            .current()
    };
    let expected_bad_principal_err = bad_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect_err("corrupt principal fails decode_receipt");
    let seeded_qprinc = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let qprinc_deps = build_reconcile_firewall_deps(
        seeded_qprinc.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::CorruptPrincipal(bad_principal),
                    ReexecBehavior::SucceedMatchingSpec,
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_contra = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        Some(spec.rule_label().as_str()),
        true,
    );
    let contra_port = LocalReconcileFirewallPort::new(
        spec.clone(),
        QueryBehavior::Status(FirewallRuleAppliedStatus::CommittedActive),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let contra_deps = build_reconcile_firewall_deps(
        seeded_contra.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                contra_port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let fin_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::FinalizeRule),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            }),
            ..Default::default()
        });
    let fin_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_form: Some(fin_plan.expected_rule_form(
            FirewallIdentifier::Linux,
            PrincipalIdFormDescriptor::EvmBytes20,
        )),
        ..Default::default()
    });
    let fin_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
        ..Default::default()
    });
    let seeded_fin = seed_stage_lease(
        fin_key,
        &fin_spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let fin_deps = build_reconcile_firewall_deps(
        seeded_fin.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    fin_spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::SucceedMatchingSpec,
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let fp_ctx = build_firewall_reconcile_fingerprint_context(
        FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
    );
    let seeded_obs = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        Some(&fp_ctx),
        Some(spec.rule_label().as_str()),
        true,
    );
    let obs_port = LocalReconcileFirewallPort::new(
        spec.clone(),
        QueryBehavior::Status(FirewallRuleAppliedStatus::Provisional),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let obs_deps = build_reconcile_firewall_deps(
        seeded_obs.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                obs_port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    // Act
    let qerr = block_on_ready(reconcile_firewall(
        &qerr_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_qerr.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("query error must propagate");
    let qbad_res = block_on_ready(reconcile_firewall(
        &qbad_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_qbad.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let qprinc_res = block_on_ready(reconcile_firewall(
        &qprinc_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_qprinc.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let contra_err = block_on_ready(reconcile_firewall(
        &contra_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_contra.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("contradictory host state must escalate");
    let fin_err = block_on_ready(reconcile_firewall(
        &fin_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            firewall_plan_params: Some(fin_plan),
            store_plan_params: Some(seeded_fin.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(fin_key),
            rule_spec: Some(fin_spec),
            ..Default::default()
        }),
    ))
    .expect_err("absent rule during FinalizeRule must escalate");
    let obs_ok = block_on_ready(reconcile_firewall(
        &obs_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_obs.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            expected_fingerprint: Some(Some(seeded_obs.composite_fingerprint)),
            fingerprint_context: Some(Some(fp_ctx.clone())),
            ..Default::default()
        }),
    ))
    .expect("observed-on-host settles cleanly");

    // Assert
    let expected_settled_at = stage_key
        .issued_at_unix_millis()
        .saturating_add(
            seeded_contra
                .store_plan_params
                .timing_policy()
                .lease_duration_millis(),
        )
        .saturating_add(1_000);
    let expected_retention = expected_settled_at.saturating_add(
        seeded_contra
            .store_plan_params
            .timing_policy()
            .retention_duration_millis(),
    );
    assert_eq!(
        qerr.escalation_disposition(),
        FirewallEscalationDisposition::RetryAfterLapse
    );
    assert_eq!(
        qerr,
        FirewallReconcileError::FirewallQuery(FirewallError::from_pre_effect_member(
            FirewallPreEffectMemberParams {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                member_source: build_boxed_firewall_member_error(
                    SampleFirewallMemberErrorOverrides {
                        reason_code: Some(503),
                        detail_label: Some("netfilter_busy".to_owned()),
                    },
                ),
                unconsumed_presence_nonce: None,
            }
        ))
    );
    let member_src = qerr
        .firewall_error()
        .and_then(|fe| fe.downcast_member_source::<SampleFirewallMemberError>())
        .expect("opaque member source downcasts");
    assert_eq!(
        member_src,
        &build_sample_firewall_member_error(SampleFirewallMemberErrorOverrides {
            reason_code: Some(503),
            detail_label: Some("netfilter_busy".to_owned()),
        })
    );
    assert_eq!(
        qbad_res,
        Err(FirewallReconcileError::PortConstruction(Box::new(
            FirewallPortConstructionError::OutputRuleLabelMismatch {
                expected_label: spec.rule_label().clone(),
                actual_label: build_firewall_rule_label(
                    FirewallRuleLabelConstructorParamsOverrides {
                        label: Some("tampered.query.label".to_owned()),
                    }
                ),
            }
        )))
    );
    assert_eq!(
        qprinc_res,
        Err(FirewallReconcileError::DeploymentIdentity(Box::new(
            expected_bad_principal_err
        )))
    );
    assert_eq!(
        contra_err.escalation_disposition(),
        FirewallEscalationDisposition::EscalateToOperator
    );
    assert_eq!(
        contra_err,
        FirewallReconcileError::ContradictoryObservedRuleState(Box::new(
            FirewallContradictoryStateDetail {
                planned_operation: FirewallOperationKind::ApplyRule,
                finality_mode: FirewallFinalityMode::Compensable,
                expected_status: FirewallRuleAppliedStatus::Provisional,
                observed_status: FirewallRuleAppliedStatus::CommittedActive,
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                settled_fencing_token: reclaimed_token,
                settled_at_unix_millis: expected_settled_at,
                retention_expires_at_unix_millis: expected_retention,
            }
        ))
    );
    assert_eq!(contra_port.reexec_calls(), 0);
    assert_eq!(
        fin_err,
        FirewallReconcileError::ContradictoryObservedRuleState(Box::new(
            FirewallContradictoryStateDetail {
                planned_operation: FirewallOperationKind::FinalizeRule,
                finality_mode: FirewallFinalityMode::Compensable,
                expected_status: FirewallRuleAppliedStatus::CommittedActive,
                observed_status: FirewallRuleAppliedStatus::Absent,
                fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                settled_fencing_token: reclaimed_token,
                settled_at_unix_millis: expected_settled_at,
                retention_expires_at_unix_millis: expected_retention,
            }
        ))
    );
    let expected_output = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        settled_fencing_token: Some(Some(reclaimed_token)),
        ..Default::default()
    });
    let expected_digest = expected_output
        .keyed_digest(FirewallOutputDigestParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            context: fp_ctx.customization(),
        })
        .expect("expected digest computes");
    assert_eq!(
        obs_ok.resolution,
        FirewallReconciliationResolution::ObservedOnHost {
            output: Box::new(expected_output),
            reclaimed_fencing_token: reclaimed_token,
            settled_at_unix_millis: expected_settled_at,
            retention_expires_at_unix_millis: expected_retention,
        }
    );
    assert_eq!(obs_port.query_calls(), 1);
    assert_eq!(obs_port.reexec_calls(), 0);
    assert_eq!(obs_ok.output_digest, Some(expected_digest));
} // reconcile_handles_host_query_errors_contradictory_state_and_observed_on_host_settlement
