//! Unit tests for `idempotency-store-port` `ResumeStageByKey` mapped store failures across all four dispositions and unexpected store-output narrowing in [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, NamespacedRecordKey, NamespacedRecordKeyPartsParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    PostCustodyEmittedOutputRefusalParams, PostCustodyMemberErrorParams,
    PreCustodyMemberErrorParams, PreCustodyRefusalErrorParams, RecordNotFoundContext,
    RecordNotFoundFromKeyParams,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
};

use crate::declaration::{PublishStageIdentifier, PublishStageOperationKind};
use crate::error::{
    PostEffectMemberErrorParams, PreEffectMemberErrorParams, PublishStageError,
    PublishStageFailedCapability, PublishStagePostEffectDisposition,
    PublishStagePreEffectDisposition, PublishStageRecoveryAction,
};

use super::test_harness::{
    ScriptedPublishPort, SeedLeaseParams, StoreHarness, WrongOutputStorePort, block_on_future,
    build_payload_at_initial_clock,
};
use super::{
    PublishStageReconcileDepsOverrides, PublishStageReconcileMemberOverrides,
    PublishStageReconcileParamsOverrides, PublishStageReconcileProtocolError,
    build_publish_stage_reconcile_deps, build_publish_stage_reconcile_member,
    reconcile_publish_stage,
};

/// Covers: XA-03@v3, BRANCH-RECONCILE-STORE-RESUME-FAILURE@v3
/// Contract: reconcile_publish_stage maps every non-special ResumeStageByKey store error across all four IdempotencyStoreDisposition values (mapping PreEffectFailure and AmbiguousInFlightFailure alike to AmbiguousInFlightFailure) and boxes IdempotencyStoreError unchanged for downcast_member_source.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey).
/// Mocked: IdempotencyStorePortSubstitute across Healthy(RecordNotFound), PreCustodyUnavailable, AmbiguousAfterCustodyCommit, and CorruptedRetainedRecordVersion states, plus a settled-post-effect ResumeStageByKey store stub.
/// Arrange: five store scenarios covering ValueRefusal (RecordNotFound and CorruptedRetainedRecordVersion), PreEffectFailure (PreCustodyUnavailable), AmbiguousInFlightFailure (AmbiguousAfterCustodyCommit on lapsed lease), and SettledPostEffectFailure.
/// Act: invoke reconcile_publish_stage on all five scenarios.
/// Assert: each returns the whole expected PublishStageError, downcasts member_source to the whole expected IdempotencyStoreError, and downcasts each member-backed store error to its exact IdempotencyStoreSubstituteMemberError.
#[test]
fn store_resume_failures_map_disposition_and_preserve_opaque_source() {
    // Arrange
    struct SettledFailureOnResumeStorePort;
    impl IIdempotencyStorePort for SettledFailureOnResumeStorePort {
        fn invoke<'a>(
            &'a self,
            _params: IdempotencyStorePortParams,
            _payload: IdempotencyStorePayload,
        ) -> IdempotencyStoreCallFuture<'a> {
            let err =
                IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                    disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(
                        IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped {
                            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                        },
                    ),
                });
            Box::pin(std::future::ready(Err(err)))
        }
    }

    let op = IdempotencyStoreOperationKind::ResumeStageByKey;
    let store_missing = StoreHarness::new();
    let payload1 = build_payload_at_initial_clock(Default::default());
    let (port1, _) = ScriptedPublishPort::new(None, None);
    let deps1 = store_missing.build_deps_with_port(port1, None);

    let store_pre = StoreHarness::new();
    store_pre.transition_state(IdempotencyStoreSubstituteState::PreCustodyUnavailable);
    let (port2, _) = ScriptedPublishPort::new(None, None);
    let deps2 = store_pre.build_deps_with_port(port2, None);

    let store_amb = StoreHarness::new();
    let payload3 = build_payload_at_initial_clock(Default::default());
    let _ = store_amb.seed_lease(SeedLeaseParams {
        stage_key: payload3.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    store_amb.transition_state(IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit);
    let (port3, _) = ScriptedPublishPort::new(None, None);
    let deps3 = store_amb.build_deps_with_port(port3, None);

    let store_corrupt = StoreHarness::new();
    let payload4 = build_payload_at_initial_clock(Default::default());
    let (tok4, fp4) = store_corrupt.seed_lease(SeedLeaseParams {
        stage_key: payload4.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: false,
    });
    store_corrupt.settle_output_directly(
        payload4.idempotency_key,
        tok4,
        fp4,
        OutputSlotCustodyMode::PublicMultiUse,
    );
    store_corrupt.transition_state(IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion);
    let (port4, _) = ScriptedPublishPort::new(None, None);
    let deps4 = store_corrupt.build_deps_with_port(port4, None);

    let store_settled = StoreHarness::new();
    let store_decl =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
    let settled_store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                Arc::new(SettledFailureOnResumeStorePort),
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(store_decl),
                },
            ),
        )])),
    });
    let (port5, _) = ScriptedPublishPort::new(None, None);
    let deps5 = build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides {
        store_deps: Some(settled_store_deps),
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            build_publish_stage_reconcile_member(Box::new(port5), Default::default()),
        )])),
    });

    // Act
    let err1 = block_on_future(reconcile_publish_stage(
        &deps1,
        store_missing.build_params(Default::default()),
        payload1.clone(),
    ))
    .expect_err("absent key must fail");
    let err2 = block_on_future(reconcile_publish_stage(
        &deps2,
        store_pre.build_params(Default::default()),
        build_payload_at_initial_clock(Default::default()),
    ))
    .expect_err("pre-custody unavailable must fail");
    let err3 = block_on_future(reconcile_publish_stage(
        &deps3,
        store_amb.build_params(Default::default()),
        payload3,
    ))
    .expect_err("ambiguous reclamation must fail");
    let err4 = block_on_future(reconcile_publish_stage(
        &deps4,
        store_corrupt.build_params(Default::default()),
        payload4,
    ))
    .expect_err("corrupted retained version must fail");
    let err5 = block_on_future(reconcile_publish_stage(
        &deps5,
        store_settled.build_params(Default::default()),
        build_payload_at_initial_clock(Default::default()),
    ))
    .expect_err("settled post-effect resume failure must fail");

    // Assert
    let assert_pre_err =
        |actual: PublishStageError,
         disposition: PublishStagePreEffectDisposition,
         recovery_action: PublishStageRecoveryAction,
         make_expected_store: &dyn Fn() -> IdempotencyStoreError,
         expected_sub: Option<IdempotencyStoreSubstituteMemberError>| {
            let expected_outer =
                PublishStageError::from_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition,
                    operation: PublishStageOperationKind::PublishDeployment,
                    failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                    recovery_action,
                    source: Box::new(make_expected_store()),
                    unconsumed_single_use_inputs: Vec::new(),
                });
            assert_eq!(actual, expected_outer);
            let inner = actual
                .downcast_member_source::<IdempotencyStoreError>()
                .expect("mapped store failure must preserve IdempotencyStoreError");
            assert_eq!(inner, &make_expected_store());
            if let Some(sub) = expected_sub {
                assert_eq!(
                    inner.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
                    Some(&sub)
                );
            }
        };
    let assert_post_err =
        |actual: PublishStageError,
         disposition: PublishStagePostEffectDisposition,
         recovery_action: PublishStageRecoveryAction,
         make_expected_store: &dyn Fn() -> IdempotencyStoreError,
         expected_sub: IdempotencyStoreSubstituteMemberError| {
            let expected_outer =
                PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                    disposition,
                    operation: PublishStageOperationKind::PublishDeployment,
                    failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                    recovery_action,
                    source: Box::new(make_expected_store()),
                });
            assert_eq!(actual, expected_outer);
            let inner = actual
                .downcast_member_source::<IdempotencyStoreError>()
                .expect("mapped post-effect store failure must preserve IdempotencyStoreError");
            assert_eq!(inner, &make_expected_store());
            assert_eq!(
                inner.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
                Some(&expected_sub)
            );
        };

    assert_pre_err(
        err1,
        PublishStagePreEffectDisposition::ValueRefusal,
        PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        &|| {
            let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                namespace: store_missing.store_params.plan_params.namespace().clone(),
                key: payload1.idempotency_key.into_stage_idempotency_key(),
            });
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: op,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                    RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams {
                        record_key,
                    }),
                )),
                unconsumed_single_use_slots: Vec::new(),
            })
        },
        None,
    );
    let sub_err2 =
        IdempotencyStoreSubstituteMemberError::StorageBackendOffline { operation_kind: op };
    assert_post_err(
        err2,
        PublishStagePostEffectDisposition::AmbiguousInFlight,
        PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
        &|| {
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: op,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(sub_err2),
                unconsumed_single_use_slots: Vec::new(),
            })
        },
        sub_err2,
    );
    let sub_err3 =
        IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted { operation_kind: op };
    assert_post_err(
        err3,
        PublishStagePostEffectDisposition::AmbiguousInFlight,
        PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
        &|| {
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: op,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(sub_err3),
            })
        },
        sub_err3,
    );
    let sub_err4 = IdempotencyStoreSubstituteMemberError::UnreadableRetainedRecordVersion {
        unsupported_version_tag: UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
    };
    assert_pre_err(
        err4,
        PublishStagePreEffectDisposition::ValueRefusal,
        PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
        &|| {
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: op,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(sub_err4),
                unconsumed_single_use_slots: Vec::new(),
            })
        },
        Some(sub_err4),
    );
    let sub_err5 =
        IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped { operation_kind: op };
    assert_post_err(
        err5,
        PublishStagePostEffectDisposition::SettledPostEffect,
        PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        &|| {
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                operation_kind: op,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(sub_err5),
            })
        },
        sub_err5,
    );
} // store_resume_failures_map_disposition_and_preserve_opaque_source

/// Covers: XA-03@v3, BRANCH-RECONCILE-STORE-UNEXPECTED-RESUME-OUTPUT@v3
/// Contract: expect_resumed_output accepts StageResumedOrReplay and fails closed with AmbiguousInFlightFailure and UnexpectedStoreOutputVariant across all 7 non-matching IdempotencyStoreOutput arms, while reconcile_publish_stage propagates call_idempotency_store's post-custody emitted-output refusal with zero port calls.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey) and direct store-output narrowing.
/// Mocked: all 8 IdempotencyStoreOutput variants and WrongOutputStorePort returning ExpiredRecordsPurged on call 1.
/// Arrange: all 8 IdempotencyStoreOutput variants for expect_resumed_output and WrongOutputStorePort wired into store_deps alongside a ScriptedPublishPort.
/// Act: invoke expect_resumed_output on every variant and invoke reconcile_publish_stage over WrongOutputStorePort.
/// Assert: expect_resumed_output accepts ResumeStageByKey and returns the whole expected AmbiguousInFlightFailure/UnexpectedStoreOutputVariant error on all 7 other variants; reconcile_publish_stage returns the whole expected AmbiguousInFlightFailure carrying the exact EmittedOutputForm IdempotencyStoreError with zero port calls.
#[test]
fn unexpected_resume_output_variant_fails_closed_before_port_dispatch() {
    // Arrange
    let all_outputs = super::test_ports::all_store_outputs();
    let store = StoreHarness::new();
    let store_decl =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
    let wrong_port = Arc::new(WrongOutputStorePort {
        delegate: store.substitute.clone(),
        wrong_on_call_number: 1,
        calls: AtomicUsize::new(0),
    });
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                wrong_port,
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(store_decl),
                },
            ),
        )])),
    });
    let (port, port_state) = ScriptedPublishPort::new(None, None);
    let member = build_publish_stage_reconcile_member(
        Box::new(port),
        PublishStageReconcileMemberOverrides::default(),
    );
    let deps = build_publish_stage_reconcile_deps(PublishStageReconcileDepsOverrides {
        store_deps: Some(store_deps),
        members: Some(BTreeMap::from([(
            PublishStageIdentifier::ExplicitPublisher,
            member,
        )])),
    });
    let params = store.build_params(PublishStageReconcileParamsOverrides {
        store_params: Some(build_idempotency_store_call_params(
            IdempotencyStoreCallParamsOverrides::default(),
        )),
        ..Default::default()
    });
    let payload = build_payload_at_initial_clock(Default::default());

    // Act
    let narrowed: Vec<_> = all_outputs
        .into_iter()
        .map(|(op, out)| {
            (
                op,
                super::validation::expect_resumed_output(
                    out,
                    PublishStageOperationKind::PublishDeployment,
                ),
            )
        })
        .collect();
    let err = block_on_future(reconcile_publish_stage(&deps, params, payload))
        .expect_err("wrong store output variant must fail closed");

    // Assert
    for (op, res) in narrowed {
        if op == IdempotencyStoreOperationKind::ResumeStageByKey {
            assert!(res.is_ok(), "ResumeStageByKey output arm must be accepted");
        } else {
            let narrow_err = res.expect_err("non-ResumeStageByKey arm must fail closed");
            let expected_protocol =
                PublishStageReconcileProtocolError::UnexpectedStoreOutputVariant {
                    expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                    actual_operation: op,
                };
            let expected_narrow_err =
                PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                    disposition: PublishStagePostEffectDisposition::AmbiguousInFlight,
                    operation: PublishStageOperationKind::PublishDeployment,
                    failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                    recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
                    source: Box::new(expected_protocol.clone()),
                });
            assert_eq!(narrow_err, expected_narrow_err);
            assert_eq!(
                narrow_err.downcast_member_source::<PublishStageReconcileProtocolError>(),
                Some(&expected_protocol)
            );
        }
    }
    let make_expected_store_err = || {
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        )
    };
    let expected_err =
        PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
            disposition: PublishStagePostEffectDisposition::AmbiguousInFlight,
            operation: PublishStageOperationKind::PublishDeployment,
            failed_capability: PublishStageFailedCapability::IdempotencyCustody,
            recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
            source: Box::new(make_expected_store_err()),
        });
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_member_source::<IdempotencyStoreError>(),
        Some(&make_expected_store_err())
    );
    let guard = port_state.lock().unwrap();
    assert!(guard.observe_calls.is_empty());
    assert!(guard.invoke_calls.is_empty());
} // unexpected_resume_output_variant_fails_closed_before_port_dispatch
