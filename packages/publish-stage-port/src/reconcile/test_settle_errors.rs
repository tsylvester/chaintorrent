//! Unit tests for `SettleStageOutcome` store failure mapping and unexpected settle-output narrowing in [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParams, PostCustodyMemberErrorParams,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteMemberError,
    IdempotencyStoreSubstituteState, TransitionSubstituteStateParams,
    TransitionSubstituteStatePayload,
};

use crate::declaration::{PublishStageIdentifier, PublishStageOperationKind};
use crate::error::{
    BoxedMemberError, PostEffectMemberErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePostEffectDisposition, PublishStageRecoveryAction,
};
use crate::port::{
    IPublishStagePort, PublishDeploymentOutputOverrides, PublishStageCallFuture,
    PublishStageOutput, PublishStagePayload, PublishStagePortParams,
    PublishStageSettlementObservation, PublishStageSettlementQueryFuture,
    PublishStageSettlementQueryPayload, build_publish_deployment_output,
};

use super::test_harness::{
    INITIAL_STORE_UNIX_MILLIS, LAPSE_ADVANCE_MILLIS, ScriptedPublishPort, SeedLeaseParams,
    StoreHarness, WrongOutputStorePort, block_on_future, build_payload_at_initial_clock,
    build_public_output_envelope, reclaimed_token_after_initial,
};
use super::{
    PublishStageReconcileDeps, PublishStageReconcileDepsOverrides,
    PublishStageReconcileMemberOverrides, PublishStageReconcileProtocolError,
    build_publish_stage_reconcile_deps, build_publish_stage_reconcile_member,
    reconcile_publish_stage,
};

fn expected_custody_post_effect_err(
    disposition: PublishStagePostEffectDisposition,
    recovery_action: PublishStageRecoveryAction,
    source: BoxedMemberError,
) -> PublishStageError {
    PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
        disposition,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::IdempotencyCustody,
        recovery_action,
        source,
    })
}

fn deps_with_custom_store(
    store_port: Arc<dyn IIdempotencyStorePort>,
    publish_port: ScriptedPublishPort,
) -> PublishStageReconcileDeps {
    let store_decl =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                store_port,
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(store_decl),
                },
            ),
        )])),
    });
    build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides {
        store_deps: Some(store_deps),
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_reconcile_member(Box::new(publish_port), Default::default()),
        )])),
    })
}

/// Covers: XA-03@v3, BRANCH-RECONCILE-SETTLE-STORE-FAILURE@v3
/// Contract: reconcile_publish_stage maps SettleStageOutcome Err(store_err) to SettledPostEffectFailure/InspectMemberDiagnosticsAndEscalate when store_err reports the stage record settled and AmbiguousInFlightFailure/ReconcileInFlightPublicationLease otherwise, boxing store_err unchanged.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(SettleStageOutcome).
/// Mocked: IdempotencyStorePortSubstitute transitioned to PostSettlementNotificationLost and an ambiguous-on-call-2 store wrapper.
/// Arrange: two lapsed leases — (a) substitute flipped to PostSettlementNotificationLost during observe_settlement, and (b) store wrapper returning AmbiguousInFlightFailure on SettleStageOutcome (call 2).
/// Act: invoke reconcile_publish_stage on both leases.
/// Assert: case (a) returns the whole expected SettledPostEffectFailure carrying the exact PostCommitResponseDropped IdempotencyStoreError and nested member source, and case (b) returns the whole expected AmbiguousInFlightFailure carrying the exact AmbiguousInFlight IdempotencyStoreError.
#[test]
fn settle_store_failure_maps_ambiguous_and_settled_dispositions() {
    // Arrange
    struct StateFlippingPort {
        substitute: IdempotencyStorePortSubstitute,
        settled_ts: u64,
    }

    impl IPublishStagePort for StateFlippingPort {
        fn invoke<'a>(
            &'a self,
            _params: PublishStagePortParams,
            _payload: PublishStagePayload,
        ) -> PublishStageCallFuture<'a> {
            panic!("invoke should not be called")
        }

        fn observe_settlement<'a>(
            &'a self,
            _params: PublishStagePortParams,
            payload: PublishStageSettlementQueryPayload,
        ) -> PublishStageSettlementQueryFuture<'a> {
            let _ = self.substitute.transition_service_state(
                TransitionSubstituteStateParams {
                    target_state: IdempotencyStoreSubstituteState::PostSettlementNotificationLost,
                },
                TransitionSubstituteStatePayload,
            );
            let output = PublishStageOutput::PublishDeployment(Box::new(
                build_publish_deployment_output(PublishDeploymentOutputOverrides {
                    settlement_outcome_envelope: Some(Some(build_public_output_envelope(
                        payload.fencing_token,
                        self.settled_ts,
                    ))),
                    ..Default::default()
                }),
            ));
            Box::pin(std::future::ready(Ok(
                PublishStageSettlementObservation::Settled(output),
            )))
        }
    }

    #[derive(Debug)]
    struct SyntheticStoreIoError;
    impl std::fmt::Display for SyntheticStoreIoError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("synthetic store io interruption")
        }
    }
    impl std::error::Error for SyntheticStoreIoError {}

    struct AmbiguousOnSettleStorePort {
        delegate: IdempotencyStorePortSubstitute,
        calls: AtomicUsize,
    }

    impl IIdempotencyStorePort for AmbiguousOnSettleStorePort {
        fn invoke<'a>(
            &'a self,
            params: IdempotencyStorePortParams,
            payload: IdempotencyStorePayload,
        ) -> IdempotencyStoreCallFuture<'a> {
            if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                let err =
                    IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                        disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                        source: Box::new(SyntheticStoreIoError),
                    });
                return Box::pin(std::future::ready(Err(err)));
            }
            self.delegate.invoke(params, payload)
        }
    }

    let settled_ts = INITIAL_STORE_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS + 100;
    let store1 = StoreHarness::new();
    let payload1 = build_payload_at_initial_clock(Default::default());
    let _ = store1.seed_lease(SeedLeaseParams {
        stage_key: payload1.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let member1 = build_publish_stage_reconcile_member(
        Box::new(StateFlippingPort {
            substitute: store1.substitute.clone(),
            settled_ts,
        }),
        PublishStageReconcileMemberOverrides::default(),
    );
    let deps1 = build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides {
        store_deps: Some(store1.store_deps.clone()),
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            member1,
        )])),
    });

    let store2 = StoreHarness::new();
    let payload2 = build_payload_at_initial_clock(Default::default());
    let _ = store2.seed_lease(SeedLeaseParams {
        stage_key: payload2.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let amb_store = Arc::new(AmbiguousOnSettleStorePort {
        delegate: store2.substitute.clone(),
        calls: AtomicUsize::new(0),
    });
    let output2 = PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
        PublishDeploymentOutputOverrides {
            settlement_outcome_envelope: Some(Some(build_public_output_envelope(
                reclaimed_token_after_initial(),
                settled_ts,
            ))),
            ..Default::default()
        },
    )));
    let (port2, _) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::Settled(output2))),
        None,
    );
    let deps2 = deps_with_custom_store(amb_store, port2);

    // Act
    let err1 = block_on_future(reconcile_publish_stage(
        &deps1,
        store1.build_params(Default::default()),
        payload1,
    ))
    .expect_err("SettleStageOutcome PostSettlementNotificationLost must return Err");
    let err2 = block_on_future(reconcile_publish_stage(
        &deps2,
        store2.build_params(Default::default()),
        payload2,
    ))
    .expect_err("SettleStageOutcome AmbiguousInFlightFailure must return Err");

    // Assert
    let sub_err1 = IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped {
        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
    };
    let make_store_err1 = || {
        IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
            disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(sub_err1),
        })
    };
    assert_eq!(
        err1,
        expected_custody_post_effect_err(
            PublishStagePostEffectDisposition::SettledPostEffect,
            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
            Box::new(make_store_err1()),
        )
    );
    let inner1 = err1
        .downcast_member_source::<IdempotencyStoreError>()
        .expect("err1 must preserve IdempotencyStoreError");
    assert_eq!(inner1, &make_store_err1());
    assert_eq!(
        inner1.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&sub_err1)
    );

    let make_store_err2 = || {
        IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
            disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(SyntheticStoreIoError),
        })
    };
    assert_eq!(
        err2,
        expected_custody_post_effect_err(
            PublishStagePostEffectDisposition::AmbiguousInFlight,
            PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
            Box::new(make_store_err2()),
        )
    );
    assert_eq!(
        err2.downcast_member_source::<IdempotencyStoreError>(),
        Some(&make_store_err2())
    );
} // settle_store_failure_maps_ambiguous_and_settled_dispositions

/// Covers: XA-03@v3, BRANCH-RECONCILE-STORE-UNEXPECTED-SETTLE-OUTPUT@v3
/// Contract: expect_settled_output accepts StageOutcomeSettled and fails closed with AmbiguousInFlightFailure and UnexpectedStoreOutputVariant across all 7 non-matching IdempotencyStoreOutput arms, while reconcile_publish_stage propagates call_idempotency_store's post-custody emitted-output refusal.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(SettleStageOutcome) and direct store-output narrowing.
/// Mocked: all 8 IdempotencyStoreOutput variants and WrongOutputStorePort returning ExpiredRecordsPurged on call 2.
/// Arrange: all 8 IdempotencyStoreOutput variants for expect_settled_output, plus a lapsed lease wrapped in WrongOutputStorePort failing on call 2.
/// Act: invoke expect_settled_output across all 8 variants and invoke reconcile_publish_stage over WrongOutputStorePort.
/// Assert: expect_settled_output accepts SettleStageOutcome and returns the whole expected AmbiguousInFlightFailure/UnexpectedStoreOutputVariant error on all 7 other variants; reconcile_publish_stage returns the whole expected SettledPostEffectFailure carrying the exact EmittedOutputForm IdempotencyStoreError.
#[test]
fn unexpected_settle_output_variant_fails_closed() {
    // Arrange
    let all_outputs = super::test_ports::all_store_outputs();
    let store = StoreHarness::new();
    let payload = build_payload_at_initial_clock(Default::default());
    let _ = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let wrong_store = Arc::new(WrongOutputStorePort {
        delegate: store.substitute.clone(),
        wrong_on_call_number: 2,
        calls: AtomicUsize::new(0),
    });
    let settled_ts = INITIAL_STORE_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS + 100;
    let output = PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
        PublishDeploymentOutputOverrides {
            settlement_outcome_envelope: Some(Some(build_public_output_envelope(
                reclaimed_token_after_initial(),
                settled_ts,
            ))),
            ..Default::default()
        },
    )));
    let (port, _) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::Settled(output))),
        None,
    );
    let deps = deps_with_custom_store(wrong_store, port);
    let params = store.build_params(Default::default());

    // Act
    let narrowed: Vec<_> = all_outputs
        .into_iter()
        .map(|(op, out)| {
            (
                op,
                super::validation::expect_settled_output(
                    out,
                    PublishStageOperationKind::PublishDeployment,
                ),
            )
        })
        .collect();
    let err = block_on_future(reconcile_publish_stage(&deps, params, payload))
        .expect_err("wrong settle output variant must fail closed");

    // Assert
    for (op, res) in narrowed {
        if op == IdempotencyStoreOperationKind::SettleStageOutcome {
            assert!(
                res.is_ok(),
                "SettleStageOutcome output arm must be accepted"
            );
        } else {
            let narrow_err = res.expect_err("non-SettleStageOutcome arm must fail closed");
            let expected_proto = PublishStageReconcileProtocolError::UnexpectedStoreOutputVariant {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: op,
            };
            assert_eq!(
                narrow_err,
                expected_custody_post_effect_err(
                    PublishStagePostEffectDisposition::AmbiguousInFlight,
                    PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
                    Box::new(expected_proto.clone()),
                )
            );
            assert_eq!(
                narrow_err.downcast_member_source::<PublishStageReconcileProtocolError>(),
                Some(&expected_proto)
            );
        }
    }
    let make_expected_store_err = || {
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        )
    };
    assert_eq!(
        err,
        expected_custody_post_effect_err(
            PublishStagePostEffectDisposition::SettledPostEffect,
            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
            Box::new(make_expected_store_err()),
        )
    );
    assert_eq!(
        err.downcast_member_source::<IdempotencyStoreError>(),
        Some(&make_expected_store_err())
    );
} // unexpected_settle_output_variant_fails_closed
