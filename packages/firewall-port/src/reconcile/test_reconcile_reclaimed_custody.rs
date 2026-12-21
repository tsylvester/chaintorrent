//! Unit tests covering reclaimed custody, fencing-token monotonicity, deduplication, fingerprint verification, and companion query-form checks for [`super::reconcile_firewall`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, StageIdempotencyKeyNarrowing, build_stage_idempotency_key,
};
use idempotency_store_port::declaration::SingleUseCustodySlotForm;

use crate::declaration::{
    FirewallActivePresenceForm, FirewallIdentifier, FirewallInputFingerprintParams,
    FirewallMemberDeclaration, FirewallOperationKind,
    FirewallPresenceNonceConstructorParamsOverrides, FirewallPresenceSlotFormDescriptor,
    FirewallRuleAppliedStatus, FirewallRuleFormDescriptor,
    FirewallRuleSpecConstructorParamsOverrides,
    build_firewall_member_declaration_constructor_params, build_firewall_presence_nonce,
    build_firewall_rule_spec,
};

use super::super::{
    FirewallFingerprintMismatchDetail, FirewallReconcileError,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    FirewallReconcileMemberParamsOverrides, ReconcileFirewallDepsConstructorParamsOverrides,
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

/// Covers: XA-03, SI-19, BRANCH-RECONCILE-RECLAIMED-CUSTODY-OR-FINGERPRINT-INVALID, BRANCH-RECONCILE-MEMBER-MISSING-QUERY-FORM
/// Contract: reconcile_firewall refuses non-monotonic tokens, mismatched deduplication labels, missing/misindexed/misformed custody slots, mismatched recomputed fingerprints, and declarations omitting companion QueryRuleState forms, emitting timing_policy.lease_duration_millis on reclamation.
/// Arrange: lapsed seeded stages wrapped with each AnomalyStorePort fault, a mismatched dedup label, a mismatched fingerprint context, and a declaration lacking QueryRuleState.
/// Act: invoke reconcile_firewall across all seven failure cases.
/// Assert: each returns its exact whole FirewallReconcileError value with zero port mutations and emits the lease_duration_millis reclamation event.
#[test]
fn reconcile_rejects_invalid_reclaimed_token_dedup_custody_fingerprint_and_missing_query_form() {
    // Arrange
    let spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let execution_key = match stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(key) => key,
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            panic!("default test stage key is non-SagaRun Execution")
        }
    };
    let port = LocalReconcileFirewallPort::new(
        spec.clone(),
        QueryBehavior::Status(FirewallRuleAppliedStatus::Absent),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let sub = CapturingTracingSubscriber::default();
    let seeded_mono = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let mono_deps = build_reconcile_firewall_deps(
        AnomalyStorePort::wrap(
            seeded_mono.substitute.clone(),
            seeded_mono.store_declaration.clone(),
            StoreAnomaly::NonMonotonicReclaimedToken,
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

    let seeded_dedup = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        Some("different.rule.label"),
        true,
    );
    let dedup_deps = build_reconcile_firewall_deps(
        seeded_dedup.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    let seeded_empty = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let empty_deps = build_reconcile_firewall_deps(
        AnomalyStorePort::wrap(
            seeded_empty.substitute.clone(),
            seeded_empty.store_declaration.clone(),
            StoreAnomaly::EmptyCustodySlotsOnReclaim,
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

    let seeded_idx = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let idx_deps = build_reconcile_firewall_deps(
        AnomalyStorePort::wrap(
            seeded_idx.substitute.clone(),
            seeded_idx.store_declaration.clone(),
            StoreAnomaly::WrongSlotIndexOnReclaim(3),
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

    let seeded_form = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let form_deps = build_reconcile_firewall_deps(
        AnomalyStorePort::wrap(
            seeded_form.substitute.clone(),
            seeded_form.store_declaration.clone(),
            StoreAnomaly::WrongSlotFormOnReclaim,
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

    let fp_ctx = build_firewall_reconcile_fingerprint_context(
        FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
    );
    let seeded_fp = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let fp_deps = build_reconcile_firewall_deps(
        seeded_fp.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );
    let expected_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32),
            nonce_bytes: Some(vec![0x5A_u8; 32]),
        });
    let expected_computed_fp = spec
        .input_fingerprint(FirewallInputFingerprintParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            customization: fp_ctx.customization(),
            execution_key: &execution_key,
            presence_nonce: Some(&expected_nonce),
        })
        .expect("expected fingerprint computes");

    let mut no_query_params =
        build_firewall_member_declaration_constructor_params(Default::default());
    no_query_params
        .accepted_rule_forms
        .retain(|f| f.operation_kind() != FirewallOperationKind::QueryRule);
    no_query_params
        .accepted_presence_forms
        .remove(&FirewallPresenceSlotFormDescriptor::AbsentForReadOnlyQuery);
    let no_query_decl =
        FirewallMemberDeclaration::try_new(no_query_params).expect("no-query declaration builds");
    let seeded_noq = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let noq_deps = build_reconcile_firewall_deps(
        seeded_noq.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides {
                    declaration: Some(no_query_decl),
                },
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );

    // Act
    let mono_err = with_captured_telemetry(&sub, || {
        block_on_ready(reconcile_firewall(
            &mono_deps,
            build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
                store_plan_params: Some(seeded_mono.store_plan_params.clone()),
                ..Default::default()
            }),
            build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
                stage_key: Some(stage_key),
                rule_spec: Some(spec.clone()),
                ..Default::default()
            }),
        ))
    })
    .expect_err("non-monotonic reclaimed token must fail");
    let dedup_res = block_on_ready(reconcile_firewall(
        &dedup_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_dedup.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let empty_res = block_on_ready(reconcile_firewall(
        &empty_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_empty.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let idx_res = block_on_ready(reconcile_firewall(
        &idx_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_idx.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let form_res = block_on_ready(reconcile_firewall(
        &form_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_form.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));
    let fp_res = block_on_ready(reconcile_firewall(
        &fp_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_fp.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            fingerprint_context: Some(Some(fp_ctx)),
            ..Default::default()
        }),
    ));
    let noq_res = block_on_ready(reconcile_firewall(
        &noq_deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded_noq.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ));

    // Assert
    assert_eq!(
        mono_err,
        FirewallReconcileError::NonMonotonicReclaimedToken {
            previous_lapsed_token: FencingToken::initial(),
            active_fencing_token: FencingToken::initial(),
        }
    );
    let events = sub.events.lock().expect("events lock");
    assert!(events.iter().any(|e| {
        e.fields.get("governed_setting").map(String::as_str)
            == Some("timing_policy.lease_duration_millis")
    }));
    drop(events);
    assert_eq!(
        dedup_res,
        Err(FirewallReconcileError::RecordedDeduplicationMismatch {
            expected_rule_label: spec.rule_label().clone(),
        })
    );
    assert_eq!(
        empty_res,
        Err(FirewallReconcileError::InvalidCustodiedPresenceSlots {
            actual_slot_count: 0,
        })
    );
    assert_eq!(
        idx_res,
        Err(FirewallReconcileError::CustodiedSlotIndexMismatch {
            actual_slot_index: 3,
        })
    );
    assert_eq!(
        form_res,
        Err(FirewallReconcileError::CustodiedSlotFormMismatch {
            expected_form: SingleUseCustodySlotForm::RawWrapper(
                FirewallActivePresenceForm::SingleUsePresenceNonce32.single_use_form_descriptor(),
            ),
            actual_form: SingleUseCustodySlotForm::RawWrapper(
                FirewallActivePresenceForm::SingleUsePresenceNonce64.single_use_form_descriptor(),
            ),
        })
    );
    assert_eq!(
        fp_res,
        Err(FirewallReconcileError::RecordedFingerprintMismatch(
            Box::new(FirewallFingerprintMismatchDetail {
                recorded: seeded_fp.composite_fingerprint,
                computed: expected_computed_fp,
            })
        ))
    );
    assert_eq!(
        noq_res,
        Err(FirewallReconcileError::QueryFormUnsupportedByMember {
            identifier: FirewallIdentifier::Linux,
            required_query_form: FirewallRuleFormDescriptor::QueryRuleState {
                base: spec.rule_form().base(),
                consent_policy: spec.rule_form().consent_policy(),
            },
        })
    );
    assert_eq!(port.query_calls(), 0);
    assert_eq!(port.reexec_calls(), 0);
} // reconcile_rejects_invalid_reclaimed_token_dedup_custody_fingerprint_and_missing_query_form
