//! Unit tests covering pre-store preconditions, validation guards, composition acceptance, and `tracing` span/error telemetry for [`super::reconcile_firewall`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, arb_malformed_principal_id,
};

use crate::acceptance::FirewallCompositionRefusal;
use crate::declaration::{
    FirewallActivePresenceForm, FirewallConsentPolicy, FirewallFinalityMode, FirewallIdentifier,
    FirewallOperationKind, FirewallPortRangeConstructorParamsOverrides, FirewallPortSelectionMode,
    FirewallPresenceSlotFormDescriptor, FirewallRuleSpecConstructorParamsOverrides,
    FirewallStageEffectMode, FirewallStagePlanParamsConstructorParamsOverrides,
    build_firewall_port_range, build_firewall_rule_spec, build_firewall_stage_plan_params,
};

use super::super::{
    FirewallEscalationDisposition, FirewallReconcileError, FirewallReconcileMemberParamsOverrides,
    FirewallRuleSpecMismatchDetail, ReconcileFirewallDepsConstructorParamsOverrides,
    ReconcileFirewallParamsOverrides, ReconcileFirewallPayloadOverrides,
    build_firewall_reconcile_member, build_reconcile_firewall_deps,
    build_reconcile_firewall_params, build_reconcile_firewall_payload, reconcile_firewall,
};
use super::test_harness::{
    CapturingTracingSubscriber, LocalReconcileFirewallPort, QueryBehavior, ReexecBehavior,
    block_on_ready, with_captured_telemetry,
};
use super::test_store_harness::seed_stage_lease;

/// Covers: XA-03, SI-19, BRANCH-RECONCILE-UNREGISTERED-FIREWALL-MEMBER, BRANCH-RECONCILE-READ-ONLY-STAGE-REFUSED, BRANCH-RECONCILE-ZERO-TIMESTAMP-REFUSED, BRANCH-RECONCILE-SAGA-RUN-KEY-REFUSED, BRANCH-RECONCILE-EXECUTION-SCOPE-REFUSED
/// Contract: reconcile_firewall refuses unregistered members, read-only QueryRule stages, zero timestamps, SagaRun stage keys, and incompatible execution scopes before touching store or port, emitting structured tracing telemetry on every exit.
/// Arrange: Linux-only ReconcileFirewallDeps and payloads targeting each precondition refusal.
/// Act: invoke reconcile_firewall under CapturingTracingSubscriber for unregistered Macos, then QueryRule, zero timestamp, SagaRun key, and SagaCompensation key on ApplyRule.
/// Assert: each returns its exact whole FirewallReconcileError with Clear disposition, zero firewall port invocations, and firewall_port.reconcile span + warn event carrying closed disposition/refusal identifiers.
#[test]
fn reconcile_refuses_unregistered_member_read_only_stage_zero_timestamp_and_invalid_keys() {
    // Arrange
    let spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let seeded = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let port = LocalReconcileFirewallPort::new(
        spec.clone(),
        QueryBehavior::Status(crate::declaration::FirewallRuleAppliedStatus::Absent),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let deps = build_reconcile_firewall_deps(
        seeded.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides::default(),
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );
    let query_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            operation_kind: Some(FirewallOperationKind::QueryRule),
            effect_mode: Some(FirewallStageEffectMode::ReadOnlyInspection),
            consent_policy: Some(FirewallConsentPolicy::Prompt),
            ..Default::default()
        });
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let comp_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
        ..Default::default()
    });
    let sub = CapturingTracingSubscriber::default();

    // Act
    let unregistered_err = with_captured_telemetry(&sub, || {
        block_on_ready(reconcile_firewall(
            &deps,
            build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
                firewall_identifier: Some(FirewallIdentifier::Macos),
                store_plan_params: Some(seeded.store_plan_params.clone()),
                ..Default::default()
            }),
            build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
                stage_key: Some(stage_key),
                rule_spec: Some(spec.clone()),
                ..Default::default()
            }),
        ))
    })
    .expect_err("unregistered member must fail");
    let ro_err = block_on_ready(reconcile_firewall(
        &deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            firewall_plan_params: Some(query_plan),
            store_plan_params: Some(seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("read-only stage must fail");
    let zero_ts_err = block_on_ready(reconcile_firewall(
        &deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            call_started_at_unix_millis: Some(0),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("zero timestamp must fail");
    let saga_err = block_on_ready(reconcile_firewall(
        &deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(saga_key),
            rule_spec: Some(spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("SagaRun key must fail");
    let scope_err = block_on_ready(reconcile_firewall(
        &deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            store_plan_params: Some(seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(comp_key),
            rule_spec: Some(spec),
            ..Default::default()
        }),
    ))
    .expect_err("SagaCompensation key on ApplyRule must fail");

    // Assert
    assert_eq!(
        unregistered_err,
        FirewallReconcileError::UnregisteredFirewallMember {
            identifier: FirewallIdentifier::Macos,
        }
    );
    assert_eq!(
        unregistered_err.escalation_disposition(),
        FirewallEscalationDisposition::Clear
    );
    let spans = sub.spans.lock().expect("spans lock");
    assert!(spans.iter().any(|s| s.name == "firewall_port.reconcile"
        && s.fields.get("firewall_member").map(String::as_str) == Some("macos")
        && s.fields.get("store_member").map(String::as_str) == Some("redb")));
    drop(spans);
    let events = sub.events.lock().expect("events lock");
    assert!(events.iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.fields.get("outcome").map(String::as_str) == Some("err")
            && e.fields.get("duration_millis").map(String::as_str) == Some("0")
            && e.fields.get("escalation_disposition").map(String::as_str) == Some("clear")
            && e.fields.get("firewall_disposition").map(String::as_str) == Some("none")
            && e.fields.get("firewall_refusal_kind").map(String::as_str) == Some("none")
            && e.fields.get("store_disposition").map(String::as_str) == Some("none")
            && e.fields.get("store_refusal_kind").map(String::as_str) == Some("none")
    }));
    drop(events);
    assert_eq!(
        ro_err,
        FirewallReconcileError::ReadOnlyStageCannotReconcile {
            operation: FirewallOperationKind::QueryRule,
        }
    );
    assert_eq!(
        ro_err.escalation_disposition(),
        FirewallEscalationDisposition::Clear
    );
    assert_eq!(zero_ts_err, FirewallReconcileError::ZeroCallStartTimestamp);
    assert_eq!(
        zero_ts_err.escalation_disposition(),
        FirewallEscalationDisposition::Clear
    );
    assert_eq!(
        saga_err,
        FirewallReconcileError::SagaRunKeyNotStageExecution {
            stage_key: saga_key,
        }
    );
    assert_eq!(
        saga_err.escalation_disposition(),
        FirewallEscalationDisposition::Clear
    );
    assert_eq!(
        scope_err,
        FirewallReconcileError::IncompatibleExecutionScope {
            operation: FirewallOperationKind::ApplyRule,
            scope: ExecutionIdempotencyScopeKind::SagaCompensation,
        }
    );
    assert_eq!(
        scope_err.escalation_disposition(),
        FirewallEscalationDisposition::Clear
    );
    assert_eq!(port.query_calls(), 0);
    assert_eq!(port.reexec_calls(), 0);
} // reconcile_refuses_unregistered_member_read_only_stage_zero_timestamp_and_invalid_keys

/// Covers: XA-03, SI-19, ST-06, BRANCH-RECONCILE-RULE-SPEC-PLAN-MISMATCH, BRANCH-RECONCILE-PRINCIPAL-RECEIPT-REFUSED, BRANCH-RECONCILE-COMPOSITION-REFUSED
/// Contract: reconcile_firewall validates rule_spec form/port parity against firewall_plan_params, runs PrincipalId::decode_receipt, and runs admit_firewall_composition before calling idempotency-store-port.
/// Arrange: Linux deps with a mismatched port range, a Random-mode out-of-range spec, a malformed PrincipalId, and an unaccepted SingleUsePresenceNonce64 presence form.
/// Act: invoke reconcile_firewall on each invalid input.
/// Assert: returns exact whole RuleSpecPlanMismatch, DeploymentIdentity, and FirewallComposition(UnacceptedPresenceForm) errors with zero port calls.
#[test]
fn reconcile_refuses_rule_spec_plan_mismatch_principal_receipt_and_composition_violations() {
    // Arrange
    let spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(Default::default());
    let seeded = seed_stage_lease(
        stage_key,
        &spec,
        FirewallActivePresenceForm::SingleUsePresenceNonce32,
        0x5A,
        None,
        None,
        true,
    );
    let port = LocalReconcileFirewallPort::new(
        spec.clone(),
        QueryBehavior::Status(crate::declaration::FirewallRuleAppliedStatus::Absent),
        ReexecBehavior::SucceedMatchingSpec,
    );
    let mut decl_params = crate::declaration::build_firewall_member_declaration_constructor_params(
        Default::default(),
    );
    decl_params
        .accepted_presence_forms
        .remove(&FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64);
    let restricted_decl = crate::declaration::FirewallMemberDeclaration::try_new(decl_params)
        .expect("restricted declaration builds");
    let deps = build_reconcile_firewall_deps(
        seeded.store_deps.clone(),
        BTreeMap::from([(
            FirewallIdentifier::Linux,
            build_firewall_reconcile_member(
                port.clone(),
                FirewallReconcileMemberParamsOverrides {
                    declaration: Some(restricted_decl),
                },
            ),
        )]),
        ReconcileFirewallDepsConstructorParamsOverrides,
    );
    let wrong_port_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        port_range: Some(build_firewall_port_range(
            FirewallPortRangeConstructorParamsOverrides {
                start_port: Some(6_889),
                end_port: Some(6_889),
            },
        )),
        ..Default::default()
    });
    let default_params = build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
        store_plan_params: Some(seeded.store_plan_params.clone()),
        ..Default::default()
    });
    let random_plan =
        build_firewall_stage_plan_params(FirewallStagePlanParamsConstructorParamsOverrides {
            port_selection_mode: Some(FirewallPortSelectionMode::Random),
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(7_000),
                    end_port: Some(7_010),
                },
            )),
            effect_mode: Some(FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            }),
            ..Default::default()
        });
    let random_expected_form = random_plan.expected_rule_form(
        FirewallIdentifier::Linux,
        PrincipalIdFormDescriptor::EvmBytes20,
    );
    let random_outside_spec =
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
            rule_form: Some(random_expected_form),
            port_range: Some(build_firewall_port_range(
                FirewallPortRangeConstructorParamsOverrides {
                    start_port: Some(7_050),
                    end_port: Some(7_050),
                },
            )),
            ..Default::default()
        });
    let malformed_principal = {
        use proptest::strategy::{Strategy, ValueTree};
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x33_u8; 32]),
        );
        arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
            .new_tree(&mut runner)
            .expect("malformed principal draws")
            .current()
    };
    let expected_principal_err = malformed_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect_err("malformed principal fails receipt decode");
    let bad_principal_spec = build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides {
        authorizing_principal: Some(malformed_principal),
        ..Default::default()
    });

    // Act
    let mismatch_err = block_on_ready(reconcile_firewall(
        &deps,
        default_params.clone(),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(wrong_port_spec.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("port mismatch must fail");
    let random_mismatch_res = block_on_ready(reconcile_firewall(
        &deps,
        build_reconcile_firewall_params(ReconcileFirewallParamsOverrides {
            firewall_plan_params: Some(random_plan),
            store_plan_params: Some(seeded.store_plan_params.clone()),
            ..Default::default()
        }),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(random_outside_spec.clone()),
            ..Default::default()
        }),
    ));
    let principal_res = block_on_ready(reconcile_firewall(
        &deps,
        default_params.clone(),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(bad_principal_spec),
            ..Default::default()
        }),
    ));
    let comp_err = block_on_ready(reconcile_firewall(
        &deps,
        default_params.clone(),
        build_reconcile_firewall_payload(ReconcileFirewallPayloadOverrides {
            stage_key: Some(stage_key),
            rule_spec: Some(spec),
            custodied_presence_form: Some(FirewallActivePresenceForm::SingleUsePresenceNonce64),
            ..Default::default()
        }),
    ))
    .expect_err("unaccepted presence form must fail composition");

    // Assert
    assert_eq!(
        mismatch_err,
        FirewallReconcileError::RuleSpecPlanMismatch(Box::new(FirewallRuleSpecMismatchDetail {
            expected_form: default_params.firewall_plan_params.expected_rule_form(
                FirewallIdentifier::Linux,
                PrincipalIdFormDescriptor::EvmBytes20,
            ),
            actual_form: wrong_port_spec.rule_form(),
            planned_range: default_params.firewall_plan_params.port_range(),
            spec_range: wrong_port_spec.port_range(),
        }))
    );
    assert_eq!(
        random_mismatch_res,
        Err(FirewallReconcileError::RuleSpecPlanMismatch(Box::new(
            FirewallRuleSpecMismatchDetail {
                expected_form: random_expected_form,
                actual_form: random_outside_spec.rule_form(),
                planned_range: random_plan.port_range(),
                spec_range: random_outside_spec.port_range(),
            }
        )))
    );
    assert_eq!(
        principal_res,
        Err(FirewallReconcileError::DeploymentIdentity(Box::new(
            expected_principal_err
        )))
    );
    assert_eq!(
        comp_err,
        FirewallReconcileError::FirewallComposition(Box::new(
            FirewallCompositionRefusal::UnacceptedPresenceForm {
                identifier: FirewallIdentifier::Linux,
                rejected_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64,
            }
        ))
    );
    assert_eq!(port.query_calls(), 0);
    assert_eq!(port.reexec_calls(), 0);
} // reconcile_refuses_rule_spec_plan_mismatch_principal_receipt_and_composition_violations
