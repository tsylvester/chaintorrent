//! Unit tests for closed-set ordering/spelling, outcome projections, secret-free diagnostics, thread safety, builders, and `mock_reconcile_publish_stage` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};

use crate::declaration::{PublishStageIdentifier, PublishStageOperationKind};

use super::test_harness::{ScriptedPublishPort, block_on_future};
use super::{
    PublishStageAlreadySettledReplayOverrides, PublishStageEscalationReason,
    PublishStageEscalationReportOverrides, PublishStageObservedOutputSettledOverrides,
    PublishStageObservedRefusalSettledOverrides, PublishStageReconcileDeps,
    PublishStageReconcileDepsOverrides, PublishStageReconcileMember,
    PublishStageReconcileMemberOverrides, PublishStageReconcileOutcome,
    PublishStageReconcileParamsOverrides, PublishStageReconcilePayloadOverrides,
    PublishStageReconcileProtocolError, PublishStageReconcileResolutionKind,
    PublishStageReconciledOutputPayload, PublishStageReexecutedAndSettledOverrides,
    PublishStageReexecutionTrigger, ReconcilePublishStageFn,
    ReconciledDerivePublisherKeysCustodyOverrides, build_publish_stage_already_settled_replay,
    build_publish_stage_escalation_report, build_publish_stage_observed_output_settled,
    build_publish_stage_observed_refusal_settled, build_publish_stage_reconcile_deps,
    build_publish_stage_reconcile_member, build_publish_stage_reconcile_params,
    build_publish_stage_reconcile_payload, build_publish_stage_reexecuted_and_settled,
    build_reconciled_derive_publisher_keys_custody, mock_reconcile_publish_stage,
    reconcile_publish_stage,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v3, BRANCH-RECONCILE-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: PublishStageReconcileResolutionKind, PublishStageReexecutionTrigger, and PublishStageEscalationReason rank in strictly ascending ALL order under BTreeSet and project distinct canonical snake-case names.
/// Arrange: reversed slices of ALL for all three closed enums.
/// Act: check adjacent Ord comparisons, collect into BTreeSet, and project name() on every variant.
/// Assert: adjacent pairs are strictly ascending, BTreeSet order matches ALL verbatim, and every name matches its canonical lowercase snake-case spelling with zero duplicates.
#[test]
fn closed_set_enums_preserve_strict_ord_and_canonical_spellings() {
    // Arrange
    let mut reversed_kinds = PublishStageReconcileResolutionKind::ALL.to_vec();
    reversed_kinds.reverse();
    let mut reversed_triggers = PublishStageReexecutionTrigger::ALL.to_vec();
    reversed_triggers.reverse();
    let mut reversed_reasons = PublishStageEscalationReason::ALL.to_vec();
    reversed_reasons.reverse();

    // Act
    let ordered_kinds: Vec<_> = reversed_kinds
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_triggers: Vec<_> = reversed_triggers
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_reasons: Vec<_> = reversed_reasons
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kind_names: Vec<&'static str> = ordered_kinds
        .iter()
        .copied()
        .map(PublishStageReconcileResolutionKind::name)
        .collect();
    let trigger_names: Vec<&'static str> = ordered_triggers
        .iter()
        .copied()
        .map(PublishStageReexecutionTrigger::name)
        .collect();
    let reason_names: Vec<&'static str> = ordered_reasons
        .iter()
        .copied()
        .map(PublishStageEscalationReason::name)
        .collect();

    // Assert
    for pair in PublishStageReconcileResolutionKind::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in PublishStageReexecutionTrigger::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        ordered_kinds.as_slice(),
        PublishStageReconcileResolutionKind::ALL.as_slice()
    );
    assert_eq!(
        kind_names,
        vec![
            "already_settled_replay",
            "observed_output_settled",
            "observed_definitive_refusal_settled",
            "reexecuted_and_settled",
            "requires_operator_escalation",
        ]
    );
    assert_eq!(
        BTreeSet::from_iter(kind_names.iter().copied()).len(),
        PublishStageReconcileResolutionKind::ALL.len()
    );
    assert_eq!(
        ordered_triggers.as_slice(),
        PublishStageReexecutionTrigger::ALL.as_slice()
    );
    assert_eq!(
        trigger_names,
        vec!["no_effect_recorded", "admitted_crash_repetition"]
    );
    assert_eq!(
        ordered_reasons.as_slice(),
        PublishStageEscalationReason::ALL.as_slice()
    );
    assert_eq!(
        reason_names,
        vec!["unqueryable_without_crash_repetition_admission"]
    );
} // closed_set_enums_preserve_strict_ord_and_canonical_spellings

/// Covers: XA-03@v3, BRANCH-RECONCILE-OUTCOME-PROJECTIONS
/// Contract: PublishStageReconcileOutcome::resolution_kind and stage_key project all five closed arms onto their exact resolution kind and carried ExecutionStageIdempotencyKey.
/// Arrange: all five PublishStageReconcileOutcome variants constructed with five distinct correlation_id stage keys.
/// Act: invoke resolution_kind() and stage_key() across all five variants.
/// Assert: every arm yields its matching PublishStageReconcileResolutionKind and its exact distinct stage key.
#[test]
fn outcome_projections_map_all_five_closed_arms() {
    // Arrange
    let keys = [0x11_u8, 0x22_u8, 0x33_u8, 0x44_u8, 0x55_u8].map(|byte| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([byte; CORRELATION_ID_BYTE_LENGTH]),
                ..Default::default()
            },
        )
    });
    let outcomes = [
        PublishStageReconcileOutcome::AlreadySettledReplay(Box::new(
            build_publish_stage_already_settled_replay(PublishStageAlreadySettledReplayOverrides {
                stage_key: Some(keys[0]),
                ..Default::default()
            }),
        )),
        PublishStageReconcileOutcome::ObservedOutputSettled(Box::new(
            build_publish_stage_observed_output_settled(
                PublishStageObservedOutputSettledOverrides {
                    stage_key: Some(keys[1]),
                    settled_output: Some(PublishStageReconciledOutputPayload::CustodiedDeriveKeys(
                        Box::new(build_reconciled_derive_publisher_keys_custody(
                            ReconciledDerivePublisherKeysCustodyOverrides::default(),
                        )),
                    )),
                    ..Default::default()
                },
            ),
        )),
        PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(Box::new(
            build_publish_stage_observed_refusal_settled(
                PublishStageObservedRefusalSettledOverrides {
                    stage_key: Some(keys[2]),
                    ..Default::default()
                },
            ),
        )),
        PublishStageReconcileOutcome::ReexecutedAndSettled(Box::new(
            build_publish_stage_reexecuted_and_settled(PublishStageReexecutedAndSettledOverrides {
                stage_key: Some(keys[3]),
                ..Default::default()
            }),
        )),
        PublishStageReconcileOutcome::RequiresOperatorEscalation(Box::new(
            build_publish_stage_escalation_report(PublishStageEscalationReportOverrides {
                stage_key: Some(keys[4]),
                ..Default::default()
            }),
        )),
    ];

    // Act
    let projected_kinds = outcomes
        .each_ref()
        .map(PublishStageReconcileOutcome::resolution_kind);
    let projected_keys = outcomes
        .each_ref()
        .map(PublishStageReconcileOutcome::stage_key);

    // Assert
    assert_eq!(projected_kinds, PublishStageReconcileResolutionKind::ALL);
    assert_eq!(projected_keys, keys);
} // outcome_projections_map_all_five_closed_arms

/// Covers: XA-03@v3, BRANCH-RECONCILE-DIAGNOSTICS-SECRET-FREE
/// Contract: PublishStageReconcileMember and PublishStageReconcileDeps format metadata-only Debug without leaking dyn IPublishStagePort internals, and PublishStageReconcileProtocolError formats secret-free Display text across all seven variants with Error::source() == Some solely on InvalidOutcomeRecord.
/// Arrange: a PublishStageReconcileMember and PublishStageReconcileDeps holding a non-Debug ScriptedPublishPort carrying a private sentinel string, plus all seven PublishStageReconcileProtocolError variants.
/// Act: format Debug on member and deps, and format Display and inspect std::error::Error::source() on every protocol error variant.
/// Assert: member and deps Debug include type/declaration metadata and omit the port sentinel; all seven Display strings name their expected operations/tokens/inner error; Error::source() is Some solely on InvalidOutcomeRecord and None on all six direct variants.
#[test]
fn diagnostics_format_secret_free_and_preserve_declaration_error_source() {
    // Arrange
    assert_send_sync_static::<PublishStageReconcileMember>();
    assert_send_sync_static::<PublishStageReconcileDeps>();
    assert_send_sync_static::<PublishStageReconcileOutcome>();
    assert_send_sync_static::<PublishStageReconcileProtocolError>();
    let _production_fn: ReconcilePublishStageFn = reconcile_publish_stage;

    let (port, _state) = ScriptedPublishPort::new(None, None);
    let member = build_publish_stage_reconcile_member(
        Box::new(port),
        PublishStageReconcileMemberOverrides::default(),
    );
    let member_debug = format!("{member:?}");
    let deps = build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides {
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            member,
        )])),
        ..Default::default()
    });
    let tok_expected = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let tok_actual = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(9_u64),
    });
    let variants = [
        (
            PublishStageReconcileProtocolError::UnexpectedStoreOutputVariant {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: IdempotencyStoreOperationKind::PurgeExpiredRecords,
            },
            "resume_stage_by_key",
            false,
        ),
        (
            PublishStageReconcileProtocolError::OutputOperationMismatch {
                expected_operation: PublishStageOperationKind::PublishDeployment,
                actual_operation: PublishStageOperationKind::DerivePublisherKeys,
            },
            "derive_publisher_keys",
            false,
        ),
        (
            PublishStageReconcileProtocolError::MissingSettlementOutcomeEnvelope {
                operation: PublishStageOperationKind::BootstrapDependencyClosure,
            },
            "bootstrap_dependency_closure",
            false,
        ),
        (
            PublishStageReconcileProtocolError::SettlementEnvelopeFencingMismatch {
                expected_token: tok_expected,
                actual_token: tok_actual,
            },
            "9",
            false,
        ),
        (
            PublishStageReconcileProtocolError::OutcomeRecordFormMismatch {
                operation: PublishStageOperationKind::SetDynamicPricingAndMint,
            },
            "set_dynamic_pricing_and_mint",
            false,
        ),
        (
            PublishStageReconcileProtocolError::InvalidOutcomeRecord(
                IdempotencyStoreDeclarationError::EmptyOutcomeOutputSlots,
            ),
            "outcome",
            true,
        ),
        (
            PublishStageReconcileProtocolError::UnexpectedObservedSettlementArm {
                operation: PublishStageOperationKind::PublishDeployment,
            },
            "publish_deployment",
            false,
        ),
    ];

    // Act
    let deps_debug = format!("{deps:?}");
    let rendered: Vec<(String, bool, bool, &'static str)> = variants
        .iter()
        .map(|(err, expected_substr, expect_source)| {
            (
                format!("{err}"),
                err.source().is_some(),
                *expect_source,
                *expected_substr,
            )
        })
        .collect();

    // Assert
    assert!(member_debug.contains("PublishStageReconcileMember"));
    assert!(member_debug.contains("ExplicitPublisher"));
    assert!(!member_debug.contains("PORT_PRIVATE_SENTINEL_9A8B"));
    assert!(deps_debug.contains("PublishStageReconcileDeps"));
    assert!(deps_debug.contains("ExplicitPublisher"));
    assert!(!deps_debug.contains("PORT_PRIVATE_SENTINEL_9A8B"));
    for (display_text, has_source, expect_source, expected_substr) in rendered {
        assert!(
            display_text
                .to_ascii_lowercase()
                .contains(&expected_substr.to_ascii_lowercase()),
            "expected '{expected_substr}' inside Display text: {display_text}"
        );
        assert_eq!(has_source, expect_source);
    }
} // diagnostics_format_secret_free_and_preserve_declaration_error_source

/// Covers: XA-03@v3, BRANCH-MOCK-RECONCILE-PUBLISH-STAGE
/// Contract: mock_reconcile_publish_stage matches ReconcilePublishStageFn and resolves immediately to AlreadySettledReplay bound to payload.idempotency_key without touching any store or port collaborator.
/// Arrange: empty PublishStageReconcileDeps, default params, and a PublishStageReconcilePayload carrying a distinct correlation_id key.
/// Act: invoke mock_reconcile_publish_stage via ReconcilePublishStageFn and poll to completion.
/// Assert: returns Ok(AlreadySettledReplay) whose stage_key() equals payload.idempotency_key and whose outcome_record.stage_key() equals payload.idempotency_key widened to StageIdempotencyKey.
#[test]
fn mock_reconcile_publish_stage_returns_aligned_already_settled_replay() {
    // Arrange
    let mock_fn: ReconcilePublishStageFn = mock_reconcile_publish_stage;
    let deps = build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides::default());
    let params =
        build_publish_stage_reconcile_params(PublishStageReconcileParamsOverrides::default());
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x63_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let payload = build_publish_stage_reconcile_payload(PublishStageReconcilePayloadOverrides {
        idempotency_key: Some(key),
        ..Default::default()
    });

    // Act
    let result = block_on_future(mock_fn(&deps, params, payload));

    // Assert
    let outcome = result.expect("mock_reconcile_publish_stage must return Ok");
    assert_eq!(
        outcome.resolution_kind(),
        PublishStageReconcileResolutionKind::AlreadySettledReplay
    );
    assert_eq!(outcome.stage_key(), key);
    match outcome {
        PublishStageReconcileOutcome::AlreadySettledReplay(replay) => {
            assert_eq!(replay.stage_key, key);
            assert_eq!(
                replay.settled_replay.outcome_record.stage_key(),
                key.into_stage_idempotency_key()
            );
        }
        PublishStageReconcileOutcome::ObservedOutputSettled(_)
        | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
        | PublishStageReconcileOutcome::ReexecutedAndSettled(_)
        | PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
            panic!("expected AlreadySettledReplay")
        }
    }
} // mock_reconcile_publish_stage_returns_aligned_already_settled_replay
