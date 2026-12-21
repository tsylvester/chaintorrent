//! Unit tests covering reclaimed-lease re-execution output conformity, settlement store errors, and completion telemetry for [`super::reconcile_firewall`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParams,
};
use idempotency_store_port::port::{IdempotencyStoreOutput, StageLeaseRenewedResponse};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, arb_malformed_principal_id,
};

use crate::declaration::{
    FirewallActivePresenceForm, FirewallIdentifier, FirewallRuleAppliedStatus,
    FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpecConstructorParamsOverrides,
    build_firewall_rule_label, build_firewall_rule_spec,
};
use crate::port::{
    FirewallOutputConstructorParamsOverrides, FirewallOutputDigestParams,
    FirewallPortConstructionError, build_firewall_output,
};

use super::super::{
    FirewallEscalationDisposition, FirewallReconcileError,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    FirewallReconcileMemberParamsOverrides, FirewallReconciliationResolution,
    FirewallReconciliationResolutionKind, ReconcileFirewallDepsConstructorParamsOverrides,
    ReconcileFirewallParamsOverrides, ReconcileFirewallPayloadOverrides,
    build_firewall_reconcile_fingerprint_context, build_firewall_reconcile_member,
    build_reconcile_firewall_deps, build_reconcile_firewall_params,
    build_reconcile_firewall_payload, reconcile_firewall,
};
use super::test_harness::{
    CapturingTracingSubscriber, LocalReconcileFirewallPort, QueryBehavior, ReexecBehavior,
    block_on_ready, with_captured_telemetry,
};
use super::test_store_harness::{AnomalyStorePort, StoreAnomaly, seed_stage_lease};

/// Covers: XA-03, SI-19, ST-06, BRANCH-RECONCILE-REEXECUTE-NONCONFORMANT-OR-SETTLE-STORE-ERROR, BRANCH-RECONCILE-REEXECUTE-AND-SETTLE-SUCCESS
/// Contract: reconcile_firewall rejects mismatched settled_fencing_token, corrupt re-executed principals, non-conformant re-executed output labels, and settle store failures, and settles conformant re-executed outcomes under the reclaimed FencingToken with ReexecutedUnderLease and full tracing telemetry.
/// Arrange: lapsed stages paired with wrong-token port, corrupt-principal port, wrong-label port, wrong-output-on-settle store wrapper, and healthy port under CapturingTracingSubscriber.
/// Act: invoke reconcile_firewall on all five cases and expect_stage_outcome_settled on a mismatched store output variant.
/// Assert: failure cases match exact whole FirewallReconcileError values; healthy path returns ReexecutedUnderLease with reclaimed token 2, exact output_digest, and recorded firewall_port.reconcile span + lease_duration_millis + ok completion events.
#[test]
fn reconcile_reexecutes_nonconformant_checks_settle_errors_and_succeeds_with_telemetry() {
    // Arrange
    let spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let reclaimed_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let wrong_tok =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(99) });

    let seeded_tok = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let tok_deps = build_reconcile_firewall_deps(
        seeded_tok.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::SucceedWithWrongToken(wrong_tok),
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
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x55_u8; 32]),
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
    let seeded_princ = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let princ_deps = build_reconcile_firewall_deps(
        seeded_princ.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::SucceedWithCorruptPrincipal(bad_principal),
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_lbl = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let lbl_deps = build_reconcile_firewall_deps(
        seeded_lbl.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
                    QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
                    ReexecBehavior::SucceedWithWrongLabel,
                ),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_settle_err = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let settle_err_deps = build_reconcile_firewall_deps(
        AnomalyStorePort::wrap(
            seeded_settle_err.substitute.clone(),
            seeded_settle_err.store_declaration.clone(),
            StoreAnomaly::WrongOutputOnSettle,
        ),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                LocalReconcileFirewallPort::new(
                    spec.clone(),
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
    let seeded_ok = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        Some(&fp_ctx),
        Some(spec.rule_label().as_str()),
        true,
    );
    let ok_port = LocalReconcileFirewallPort::new(
        spec.clone(),
        QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let ok_deps = build_reconcile_firewall_deps(
        seeded_ok.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                ok_port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );
    let sub = CapturingTracingSubscriber::default();

    // Act
    let tok_res = block_on_ready(reconcile_firewall(
        &tok_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_tok.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let princ_res = block_on_ready(reconcile_firewall(
        &princ_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_princ.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let lbl_res = block_on_ready(reconcile_firewall(
        &lbl_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_lbl.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let settle_err = block_on_ready(reconcile_firewall(
        &settle_err_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_settle_err.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("wrong store output on settle must fail");
    let unexpected_helper_res = super::super::settlement::expect_stage_outcome_settled(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
            output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: seeded_settle_err.store_plan_params.namespace().clone(),
                scope_kind: stage_key.scope_kind(),
            },
            stage_key,
            active_fencing_token: FencingToken::initial(),
            renewed_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(10),
            lease_expires_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(5_010),
        })),
    );
    let success = with_captured_telemetry(&sub, || {
        block_on_ready(reconcile_firewall(
            &ok_deps,
            build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
                store_plan_params: Some(seeded_ok.store_plan_params.clone()),
                ..Default::default()
            }),
            build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
                stage_key: Some(stage_key),
                rule_spec: Some(spec.clone()),
                expected_fingerprint: Some(Some(seeded_ok.composite_fingerprint)),
                fingerprint_context: Some(Some(fp_ctx.clone())),
                ..Default::default()
            }),
        ))
    })
    .expect("reclaimed re-execution and settlement succeed");

    // Assert
    assert_eq!(
        tok_res,
        Err(FirewallReconcileError::SettledFencingTokenMismatch {
            expected_token: reclaimed_token,
            actual_token: Some(wrong_tok),
        })
    );
    assert_eq!(
        princ_res,
        Err(FirewallReconcileError::DeploymentIdentity(Box::new(
            expected_bad_principal_err
        )))
    );
    assert_eq!(
        lbl_res,
        Err(FirewallReconcileError::PortConstruction(Box::new(
            FirewallPortConstructionError::OutputRuleLabelMismatch {
                expected_label: spec.rule_label().clone(),
                actual_label: build_firewall_rule_label(
                    FirewallRuleLabelConstructorParamsOverrides {
                        label: Some("tampered.reexec.label".to_owned()),
                    }
                ),
            }
        )))
    );
    let expected_settle_store_err = IdempotencyStoreError::from_post_custody_emitted_output_refusal(
        PostCustodyEmittedOutputRefusalParams {
            disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            declaration_error: None,
        },
    );
    assert_eq!(
        settle_err.escalation_disposition(),
        FirewallEscalationDisposition::EscalateToOperator
    );
    assert_eq!(
        settle_err,
        FirewallReconcileError::IdempotencyStore(Box::new(expected_settle_store_err))
    );
    assert_eq!(
        unexpected_helper_res,
        Err(FirewallReconcileError::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );

    let expected_settled_at = stage_key
        .issued_at_unix_millis()
        .saturating_add(
            seeded_ok
                .store_plan_params
                .timing_policy()
                .lease_duration_millis(),
        )
        .saturating_add(1_000);
    let expected_retention = expected_settled_at.saturating_add(
        seeded_ok
            .store_plan_params
            .timing_policy()
            .retention_duration_millis(),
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
        .expect("reexecuted digest computes");
    assert_eq!(
        success.resolution.kind(),
        FirewallReconciliationResolutionKind::ReexecutedUnderLease
    );
    assert_eq!(
        success.resolution,
        FirewallReconciliationResolution::ReexecutedUnderLease {
            output: Box::new(expected_output),
            reclaimed_fencing_token: reclaimed_token,
            settled_at_unix_millis: expected_settled_at,
            retention_expires_at_unix_millis: expected_retention,
        }
    );
    assert_eq!(success.output_digest, Some(expected_digest));
    assert_eq!(ok_port.query_calls(), 1);
    assert_eq!(ok_port.reexec_calls(), 1);
    assert_eq!(
        ok_port.last_reclaimed_token().map(FencingToken::sequence),
        Some(2)
    );
    let spans = sub.spans.lock().expect("spans lock");
    assert!(spans.iter().any(|s| s.name == "firewall_port.reconcile"));
    drop(spans);
    let events = sub.events.lock().expect("events lock");
    assert!(events.iter().any(|e| {
        e.fields.get("governed_setting").map(String::as_str)
            == Some("timing_policy.lease_duration_millis")
    }));
    assert!(events.iter().any(|e| {
        e.fields.get("outcome").map(String::as_str) == Some("ok")
            && e.fields.get("resolution_kind").map(String::as_str) == Some("reexecuted_under_lease")
    }));
} // reconcile_reexecutes_nonconformant_checks_settle_errors_and_succeeds_with_telemetry
