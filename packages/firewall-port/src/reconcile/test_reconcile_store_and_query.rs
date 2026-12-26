//! Unit tests covering store resume/replay errors, unexpected store outputs, and settled replay conformity for [`super::reconcile_firewall`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    build_observed_service_settlement, build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, InFlightRecordLease,
    InFlightStageLease, InFlightStageLeaseConstructorParams, NamespacedStageKey,
    NamespacedStageKeyConstructorParams, ObservedSettlementOutcomeRecord,
    ObservedSettlementOutcomeRecordConstructorParamsOverrides,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams,
    PostCustodyEmittedOutputRefusalParams, PreCustodyRefusalErrorParams,
    ReplayedFailureErrorParams,
};
use idempotency_store_port::port::{IdempotencyStoreOutput, StageLeaseRenewedResponse};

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
    FirewallEscalationDisposition, FirewallOutcomeCodecError, FirewallReconcileError,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    FirewallReconcileMemberParamsOverrides, FirewallReconciliationResolutionKind,
    ReconcileFirewallDepsConstructorParamsOverrides, ReconcileFirewallParamsOverrides,
    ReconcileFirewallPayloadOverrides, build_firewall_reconcile_fingerprint_context,
    build_firewall_reconcile_member, build_reconcile_firewall_deps,
    build_reconcile_firewall_params, build_reconcile_firewall_payload, reconcile_firewall,
};
use super::test_harness::{
    LocalReconcileFirewallPort, QueryBehavior, ReexecBehavior, block_on_ready,
};
use super::test_store_harness::{
    AnomalyStorePort, StoreAnomaly, seed_stage_lease, settle_observed_failure_on_substitute,
    settle_output_on_substitute,
};

/// Covers: XA-03@v2, SI-19@v2, BRANCH-RECONCILE-RESUME-STORE-ERROR, BRANCH-RECONCILE-RESUME-UNEXPECTED-STORE-OUTPUT, BRANCH-RECONCILE-SETTLED-REPLAY-NONCONFORMANT, BRANCH-RECONCILE-SETTLED-REPLAY-SUCCESS
/// Contract: reconcile_firewall surfaces store errors (LiveLeaseConflict, ReplayedFailure) unchanged, rejects unexpected store output variants, refuses corrupt and non-conformant settled slots, and short-circuits valid settled replays with optional output_digest and zero IFirewallPort calls.
/// Arrange: live lease, replayed-failure settled stage, unexpected store output wrapper, corrupt settled slot, label-mismatched settled slot, and valid settled OutputProducts stage.
/// Act: invoke reconcile_firewall across all six scenarios and expect_resumed_or_replay on a mismatched store output variant.
/// Assert: live lease, replayed failure, wrong output, corrupt slot, and label-mismatched replay match exact whole FirewallReconcileError values, and valid replay returns SettledReplay with exact output_digest and 0 port calls.
#[test]
fn reconcile_handles_store_resume_errors_unexpected_output_and_settled_replay_paths() {
    // Arrange
    let spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let port = LocalReconcileFirewallPort::new(
        spec.clone(),
        QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let live_seeded = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        false,
    );
    let live_deps = build_reconcile_firewall_deps(
        live_seeded.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let replayed_seeded = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        false,
    );
    settle_observed_failure_on_substitute(
        &replayed_seeded,
        stage_key,
        ObservedSettlementFactKind::NoEffectObserved,
    );
    let replayed_deps = build_reconcile_firewall_deps(
        replayed_seeded.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let lapsed_seeded = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let wrong_out_deps = build_reconcile_firewall_deps(
        AnomalyStorePort::wrap(
            lapsed_seeded.substitute.clone(),
            lapsed_seeded.store_declaration.clone(),
            StoreAnomaly::WrongOutputOnResume,
        ),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let settled_seeded = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        false,
    );
    let settled_output = build_firewall_output(FirewallOutputConstructorParamsOverrides {
        settled_fencing_token: Some(Some(settled_seeded.initial_fencing_token)),
        ..Default::default()
    });
    settle_output_on_substitute(&settled_seeded, stage_key, settled_output.clone());
    let corrupt_replay_deps = build_reconcile_firewall_deps(
        AnomalyStorePort::wrap(
            settled_seeded.substitute.clone(),
            settled_seeded.store_declaration.clone(),
            StoreAnomaly::CorruptSettledOutputSlot,
        ),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );
    let replay_deps = build_reconcile_firewall_deps(
        settled_seeded.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let mismatched_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        rule_label: Some(build_firewall_rule_label(
            FirewallRuleLabelConstructorParamsOverrides {
                label: Some("other.settled.label".to_owned()),
            },
        )),
        ..Default::default()
    });
    let fp_ctx = build_firewall_reconcile_fingerprint_context(
        FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
    );

    // Act
    let live_err = block_on_ready(reconcile_firewall(
        &live_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(live_seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("live lease must return LiveLeaseConflict");
    let replayed_err = block_on_ready(reconcile_firewall(
        &replayed_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(replayed_seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("replayed failure must surface IdempotencyStore");
    let wrong_out_err = block_on_ready(reconcile_firewall(
        &wrong_out_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(lapsed_seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("wrong store output on resume must fail");
    let unexpected_helper_res = super::super::settlement::expect_resumed_or_replay(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
            output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: lapsed_seeded.store_plan_params.namespace().clone(),
                scope_kind: stage_key.scope_kind(),
            },
            stage_key,
            active_fencing_token: FencingToken::initial(),
            renewed_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(10),
            lease_expires_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(5_010),
        })),
    );
    let corrupt_replay_res = block_on_ready(reconcile_firewall(
        &corrupt_replay_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(settled_seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let nonconformant_replay_res = block_on_ready(reconcile_firewall(
        &replay_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(settled_seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(mismatched_spec.clone()),
            ..Default::default()
        }),
    ));
    let replay_ok = block_on_ready(reconcile_firewall(
        &replay_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(settled_seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec),
            fingerprint_context: Some(Some(fp_ctx.clone())),
            ..Default::default()
        }),
    ))
    .expect("valid settled replay succeeds");

    // Assert
    let expected_live_lease = InFlightStageLease::try_new(InFlightStageLeaseConstructorParams {
        stage_key: NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
            namespace: live_seeded.store_plan_params.namespace().clone(),
            stage_key,
        })
        .expect("namespaced stage key builds"),
        active_fencing_token: live_seeded.initial_fencing_token,
        lease_expires_at_unix_millis: stage_key.issued_at_unix_millis().saturating_add(
            live_seeded
                .store_plan_params
                .timing_policy()
                .lease_duration_millis(),
        ),
    })
    .expect("in-flight stage lease builds");
    let expected_live_store_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(
                idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
            ),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                LiveLeaseConflictContext::from_in_flight_lease(LiveLeaseConflictFromLeaseParams {
                    lease: InFlightRecordLease::Stage(expected_live_lease),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    assert_eq!(
        live_err.escalation_disposition(),
        FirewallEscalationDisposition::RetryAfterLapse
    );
    assert_eq!(
        live_err,
        FirewallReconcileError::IdempotencyStore(Box::new(expected_live_store_err))
    );

    let expected_replayed_settled_at = stage_key.issued_at_unix_millis().saturating_add(500);
    let expected_replayed_record: ObservedSettlementOutcomeRecord =
        build_observed_settlement_outcome_record(
            ObservedSettlementOutcomeRecordConstructorParamsOverrides {
                namespace: Some(replayed_seeded.store_plan_params.namespace().clone()),
                stage_key: Some(stage_key),
                input_fingerprint: Some(replayed_seeded.composite_fingerprint),
                deduplication_identity: Some(None),
                fencing_token: Some(replayed_seeded.initial_fencing_token),
                settled_at_unix_millis: Some(expected_replayed_settled_at),
                observed_settlement: Some(build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                        observed_at_unix_millis: Some(expected_replayed_settled_at),
                        observed_fact_bytes: Some(vec![0x01, 0x02, 0x03]),
                    },
                )),
                ..Default::default()
            },
        );
    let expected_replayed_store_err =
        IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(
                idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
            ),
            observed_outcome: expected_replayed_record.clone(),
        });
    assert_eq!(
        replayed_err.escalation_disposition(),
        FirewallEscalationDisposition::Clear
    );
    assert_eq!(
        replayed_err.replayed_failure_outcome(),
        Some(&expected_replayed_record)
    );
    assert_eq!(
        replayed_err,
        FirewallReconcileError::IdempotencyStore(Box::new(expected_replayed_store_err))
    );

    let expected_wrong_out_store_err =
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(
                    idempotency_store_port::declaration::IdempotencyStoreIdentifier::Redb,
                ),
                declaration_error: None,
            },
        );
    assert_eq!(
        wrong_out_err.escalation_disposition(),
        FirewallEscalationDisposition::EscalateToOperator
    );
    assert_eq!(
        wrong_out_err,
        FirewallReconcileError::IdempotencyStore(Box::new(expected_wrong_out_store_err))
    );
    assert_eq!(
        unexpected_helper_res,
        Err(FirewallReconcileError::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    assert_eq!(
        corrupt_replay_res,
        Err(FirewallReconcileError::OutcomeCodec(
            FirewallOutcomeCodecError::UnsupportedEncodingVersion { wire_code: 0xFF_u8 }
        ))
    );
    assert_eq!(
        nonconformant_replay_res,
        Err(FirewallReconcileError::PortConstruction(Box::new(
            FirewallPortConstructionError::OutputRuleLabelMismatch {
                expected_label: mismatched_spec.rule_label().clone(),
                actual_label: settled_output.rule_label().clone(),
            }
        )))
    );
    let expected_replay_digest = settled_output
        .keyed_digest(FirewallOutputDigestParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            context: fp_ctx.customization(),
        })
        .expect("replay digest computes");
    assert_eq!(
        replay_ok.resolution.kind(),
        FirewallReconciliationResolutionKind::SettledReplay
    );
    assert_eq!(replay_ok.resolution.output(), &settled_output);
    assert_eq!(replay_ok.output_digest, Some(expected_replay_digest));
    assert_eq!(port.query_calls(), 0);
    assert_eq!(port.reexec_calls(), 0);
} // reconcile_handles_store_resume_errors_unexpected_output_and_settled_replay_paths
