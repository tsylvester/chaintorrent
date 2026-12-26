//! Unit tests for `reconcile_cas` store resume error propagation and settled replay verification and success in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyNarrowing, build_fencing_token,
    build_input_fingerprint, build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordConstructorParamsOverrides, IdempotencyOutcomeRecordForm,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    NamespacedRecordKey, NamespacedRecordKeyPartsParamsOverrides,
    ObservedSettlementOutcomeRecordConstructorParamsOverrides, OutcomeOutputSlotDeclaration,
    ServiceDeduplicationIdentity, SingleOutputOutcomeFormParamsOverrides,
    ValidatedDeduplicationIdentityParamsOverrides, ValidatedDeduplicationProduct,
    build_idempotency_outcome_record, build_namespaced_record_key_parts_params,
    build_observed_settlement_outcome_record, build_single_output_outcome_form_params,
    build_valid_outcome_output_slot_params, build_validated_deduplication_identity_params,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    PostCustodyEmittedOutputRefusalParamsOverrides, PreCustodyRefusalErrorParamsOverrides,
    RecordNotFoundContext, RecordNotFoundFromKeyParamsOverrides,
    ReplayedFailureErrorParamsOverrides, build_post_custody_emitted_output_refusal_params,
    build_pre_custody_refusal_error_params, build_record_not_found_from_key_params,
    build_replayed_failure_error_params,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreOutput, SettledOutputSlotClaimEntryOverrides,
    SettledOutputSlotStatus, SettledStageReplayOverrides, StageLeaseRenewedResponseOverrides,
    StageResumeDecision, StageResumedOrReplayResponseOverrides,
    build_settled_output_slot_claim_entry, build_settled_stage_replay,
    build_stage_lease_renewed_response, build_stage_resumed_or_replay_response,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES, build_idempotency_store_port_substitute,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    build_merkle_root_product,
};

use crate::declaration::CasIdentifier;
use crate::port::{
    CasCommitArtifactOutputOverrides, CasCommittedArtifactOverrides, CasOutput,
    build_cas_commit_artifact_output, build_cas_committed_artifact,
};

use super::engine::reconcile_cas;
use super::interface::{
    CAS_RECONCILE_OUTCOME_SLOT_INDEX, CasReconcileError, CasReconcileRecordViolation,
    CasReconcileSuccessReturn, SeededSettlementKind, SharedCasPort,
};
use super::mock::{
    CasOutcomeSlotFrameOverrides, CasReconcileDepsOverrides, CasReconcileReplayReportOverrides,
    build_cas_outcome_slot_frame, build_cas_reconcile_deps, build_cas_reconcile_params,
    build_cas_reconcile_payload, build_cas_reconcile_registered_member,
    build_cas_reconcile_replay_report,
};
use super::test_harness::{ScriptedCasPort, ScriptedStorePort, TEST_BASE_UNIX_MILLIS, poll_ready};
use super::test_seed::seed_settled_record_live;

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-RECONCILE-STORE-RESUME-ERROR-PROPAGATED@v3, BRANCH-RECONCILE-SETTLED-REPLAY-SUCCESS@v3, BRANCH-RECONCILE-SETTLED-REPLAY-VIOLATION@v3
/// Contract: reconcile_cas propagates store errors (including RecordNotFound, ReplayedFailure with is_settled_in_store == true, and ReceiptFormRefusal on non-conformant store output arms), replays valid settled OutputProducts with zero ICasPort call, and rejects corrupted settled replays fail-closed.
/// Arrange: IdempotencyStorePortSubstitute for missing record, settled ObservedSettlement, and settled OutputProducts, plus ScriptedStorePort for wrong store output arm and corrupted replay records.
/// Act: invoke reconcile_cas across each scenario.
/// Assert: missing record yields exact IdempotencyStore(RecordNotFound), ObservedSettlement yields exact IdempotencyStore(ReplayedFailure) with is_settled_in_store() == true, valid OutputProducts yields SettledOutputReplay with 0 CAS calls, wrong store arm yields exact IdempotencyStore(ReceiptFormRefusal), and corrupted replay yields exact ReclaimedRecordViolation.
#[test]
fn reconcile_store_resume_propagation_and_settled_replay_paths_hold() {
    // Arrange
    let params = build_cas_reconcile_params(Default::default());
    let payload = build_cas_reconcile_payload(Default::default());
    let cas_port = ScriptedCasPort::new(Vec::new());
    let cloned_cas = Arc::clone(&cas_port);
    let shared_cas: SharedCasPort = cloned_cas;
    let root = payload.expected_target_root.expect("default root present");
    let root_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: Some(MerkleRootView::PlaintextPublic {
            root: root.into_merkle_root(),
        }),
    });

    // 1. Missing record -> RecordNotFound
    let empty_store = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0x5E_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
                },
            )),
            initial_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
            confined_namespace: Some(Some(params.store_plan_params.namespace().clone())),
            ..Default::default()
        },
    ));
    let empty_store_port: Arc<dyn IIdempotencyStorePort> = empty_store;
    let deps_empty = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(empty_store_port, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(Arc::clone(&shared_cas), Default::default()),
        )])),
    });

    // 2. ObservedSettlement -> ReplayedFailure (is_settled_in_store == true)
    let obs_store = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0x5E_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
                },
            )),
            initial_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
            confined_namespace: Some(Some(params.store_plan_params.namespace().clone())),
            ..Default::default()
        },
    ));
    let obs_fp = seed_settled_record_live(
        &obs_store,
        &params,
        payload.run_key,
        payload.stage_key,
        Some(root),
        SeededSettlementKind::ObservedFact(ObservedSettlementFactKind::NoEffectObserved),
    );
    let obs_store_port: Arc<dyn IIdempotencyStorePort> = obs_store;
    let deps_obs = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(obs_store_port, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(Arc::clone(&shared_cas), Default::default()),
        )])),
    });
    let expected_observed_outcome = build_observed_settlement_outcome_record(
        ObservedSettlementOutcomeRecordConstructorParamsOverrides {
            namespace: Some(params.store_plan_params.namespace().clone()),
            stage_key: Some(payload.stage_key),
            input_fingerprint: Some(obs_fp),
            deduplication_identity: Some(Some(
                ServiceDeduplicationIdentity::from_validated_product(
                    build_validated_deduplication_identity_params(
                        ValidatedDeduplicationIdentityParamsOverrides {
                            product: Some(ValidatedDeduplicationProduct::MerkleArtifact {
                                artifact_root: root.into_merkle_root(),
                            }),
                        },
                    ),
                ),
            )),
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
            observed_settlement: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                    observed_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                    observed_fact_bytes: Some(vec![1_u8, 1_u8, 0_u8]),
                },
            )),
        },
    );

    // 3. Valid settled OutputProducts -> SettledOutputReplay with 0 CAS calls
    let settled_store = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0x5E_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
                },
            )),
            initial_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
            confined_namespace: Some(Some(params.store_plan_params.namespace().clone())),
            ..Default::default()
        },
    ));
    let settled_token = FencingToken::initial();
    let expected_output = CasOutput::CommitArtifact(build_cas_commit_artifact_output(
        CasCommitArtifactOutputOverrides {
            committed_artifact: Some(build_cas_committed_artifact(
                CasCommittedArtifactOverrides {
                    committed_root: Some(root_product.clone()),
                    verified_root: Some(root),
                    ..Default::default()
                },
            )),
            settled_fencing_token: Some(settled_token),
            ..Default::default()
        },
    ));
    let _ = seed_settled_record_live(
        &settled_store,
        &params,
        payload.run_key,
        payload.stage_key,
        Some(root),
        SeededSettlementKind::Output(&expected_output),
    );
    let settled_store_port: Arc<dyn IIdempotencyStorePort> = settled_store;
    let deps_settled = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        settled_store_port,
                        Default::default(),
                    ),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(Arc::clone(&shared_cas), Default::default()),
        )])),
    });

    // 4. Unexpected store output arm (StageLeaseRenewed instead of StageResumedOrReplay)
    let wrong_arm_store: Arc<dyn IIdempotencyStorePort> = ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            StageLeaseRenewedResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::StageLeaseRenewed {
                    namespace: params.store_plan_params.namespace().clone(),
                    scope_kind: payload.stage_key.scope_kind(),
                }),
                stage_key: Some(payload.stage_key),
                active_fencing_token: Some(FencingToken::initial()),
                renewed_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                lease_expires_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS.saturating_add(30_000)),
            },
        ))),
    )]);
    let deps_wrong_arm = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(wrong_arm_store, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(Arc::clone(&shared_cas), Default::default()),
        )])),
    });

    // 5. Corrupted settled replay (token inside encoded CasOutput != record fencing_token)
    let bad_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(7) });
    let wrong_token_output = CasOutput::CommitArtifact(build_cas_commit_artifact_output(
        CasCommitArtifactOutputOverrides {
            committed_artifact: Some(build_cas_committed_artifact(
                CasCommittedArtifactOverrides {
                    committed_root: Some(root_product),
                    verified_root: Some(root),
                    ..Default::default()
                },
            )),
            settled_fencing_token: Some(bad_token),
            ..Default::default()
        },
    ));
    let bad_frame = build_cas_outcome_slot_frame(CasOutcomeSlotFrameOverrides {
        cas_output: Some(wrong_token_output),
    });
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(
        build_valid_outcome_output_slot_params(Default::default()),
    );
    let expected_outcome_form = IdempotencyOutcomeRecordForm::from_single_output_slot(
        build_single_output_outcome_form_params(SingleOutputOutcomeFormParamsOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            output_slot: Some(slot_decl),
        }),
    );
    let bad_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(params.store_plan_params.namespace().clone()),
            stage_key: Some(payload.stage_key),
            input_fingerprint: Some(build_input_fingerprint(Default::default())),
            deduplication_identity: Some(None),
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    record_version: Some(SettlementOutcomeRecordVersion::V1),
                    fencing_token: Some(FencingToken::initial()),
                    settled_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: vec![build_settled_output_slot(
                            SettledOutputSlotConstructorParamsOverrides {
                                slot_index: Some(CAS_RECONCILE_OUTCOME_SLOT_INDEX),
                                custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                                encoded_bytes: Some(bad_frame.as_encoded_bytes().to_vec()),
                            },
                        )],
                    }),
                },
            )),
            output_slot_declarations: Some(vec![slot_decl]),
        });
    let corrupt_replay_store: Arc<dyn IIdempotencyStorePort> = ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
            build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                    namespace: params.store_plan_params.namespace().clone(),
                    scope_kind: payload.stage_key.scope_kind(),
                    custodied_input_slots: Vec::new(),
                    expected_outcome_form,
                }),
                decision: Some(StageResumeDecision::SettledReplay(Box::new(
                    build_settled_stage_replay(SettledStageReplayOverrides {
                        outcome_record: Some(bad_record),
                        retention_expires_at_unix_millis: Some(
                            TEST_BASE_UNIX_MILLIS.saturating_add(60_000),
                        ),
                        output_slot_statuses: Some(vec![build_settled_output_slot_claim_entry(
                            SettledOutputSlotClaimEntryOverrides {
                                declaration: Some(slot_decl),
                                status: Some(SettledOutputSlotStatus::MultiUseAvailable),
                            },
                        )]),
                    }),
                ))),
            }),
        )),
    )]);
    let deps_corrupt = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        corrupt_replay_store,
                        Default::default(),
                    ),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(shared_cas, Default::default()),
        )])),
    });

    // Act
    let err_missing = poll_ready(reconcile_cas(&deps_empty, params.clone(), payload.clone()))
        .expect_err("missing store record propagates RecordNotFound");
    let err_replayed_failure =
        poll_ready(reconcile_cas(&deps_obs, params.clone(), payload.clone()))
            .expect_err("ObservedSettlement propagates ReplayedFailure");
    let replay_ok = poll_ready(reconcile_cas(
        &deps_settled,
        params.clone(),
        payload.clone(),
    ))
    .expect("settled OutputProducts replays cleanly");
    let err_wrong_arm = poll_ready(reconcile_cas(
        &deps_wrong_arm,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("wrong store output arm must fail");
    let err_corrupt = poll_ready(reconcile_cas(
        &deps_corrupt,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("token mismatch in settled replay must fail");

    // Assert
    let exec_stage_key = match payload.stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(key) => key,
        StageIdempotencyKeyNarrowing::SagaRun(_) => panic!("expected execution stage key"),
    };
    let retention_duration_millis = params
        .store_plan_params
        .timing_policy()
        .retention_duration_millis();
    let expected_missing = CasReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(build_pre_custody_refusal_error_params(
            PreCustodyRefusalErrorParamsOverrides {
                disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                refusal: Some(IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                    RecordNotFoundContext::from_record_key(build_record_not_found_from_key_params(
                        RecordNotFoundFromKeyParamsOverrides {
                            record_key: Some(NamespacedRecordKey::from_parts(
                                build_namespaced_record_key_parts_params(
                                    NamespacedRecordKeyPartsParamsOverrides {
                                        namespace: Some(
                                            params.store_plan_params.namespace().clone(),
                                        ),
                                        key: Some(payload.stage_key),
                                    },
                                ),
                            )),
                        },
                    )),
                ))),
                unconsumed_single_use_slots: Some(Vec::new()),
            },
        )),
    ));
    let expected_replayed_failure = CasReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_replayed_failure(build_replayed_failure_error_params(
            ReplayedFailureErrorParamsOverrides {
                disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                observed_outcome: Some(expected_observed_outcome),
            },
        )),
    ));
    let expected_wrong_arm = CasReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            build_post_custody_emitted_output_refusal_params(
                PostCustodyEmittedOutputRefusalParamsOverrides {
                    disposition: Some(IdempotencyStorePostCustodyDisposition::AmbiguousInFlight),
                    operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                    member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                    declaration_error: Some(None),
                },
            ),
        ),
    ));
    assert!(!err_missing.is_settled_in_store());
    assert_eq!(err_missing, expected_missing);
    assert!(err_replayed_failure.is_settled_in_store());
    assert_eq!(err_replayed_failure, expected_replayed_failure);
    assert_eq!(
        replay_ok,
        CasReconcileSuccessReturn::SettledOutputReplay(Box::new(
            build_cas_reconcile_replay_report(CasReconcileReplayReportOverrides {
                stage_key: Some(exec_stage_key),
                cas_identifier: Some(params.cas_identifier),
                store_identifier: Some(params.store_identifier),
                settled_fencing_token: Some(settled_token),
                settled_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                retention_expires_at_unix_millis: Some(
                    TEST_BASE_UNIX_MILLIS.saturating_add(retention_duration_millis),
                ),
                cas_output: Some(expected_output),
            })
        ))
    );
    assert_eq!(err_wrong_arm, expected_wrong_arm);
    assert_eq!(
        err_corrupt,
        CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::NonMonotonicFencingGrant {
                previous_lapsed_token: bad_token,
                active_fencing_token: FencingToken::initial(),
            }
        ))
    );
    assert!(cas_port.calls().is_empty());
} // reconcile_store_resume_propagation_and_settled_replay_paths_hold
