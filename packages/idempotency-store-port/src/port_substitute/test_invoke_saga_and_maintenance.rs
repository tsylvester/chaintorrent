//! Unit tests for run-level `CheckpointSagaRun`, bounded cursor-paginated `ListLapsedRecords` with closed `LapsedRecordFilter` matching, and settled-only `PurgeExpiredRecords` preserving unsettled and `EscalatedUnresolvable` runs on [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    build_deployment_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, ValidatedCaip2ChainIdParams,
    build_intent_nonce,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStorePlanParamsOverrides,
    RetentionAndLeasePolicyOverrides, SagaRunLifecycleState, SagaRunProgressRecordOverrides,
    ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct, build_idempotency_store_plan_params,
    build_retention_and_lease_policy, build_saga_run_progress_record,
    build_single_use_custody_slot,
};
use crate::error::{
    IdempotencyStoreCause, IdempotencyStoreError, IdempotencyStoreErrorOverrides,
    IdempotencyStoreRefusalDetail, LeaseLapsedContextOverrides, LiveLeaseConflictContextOverrides,
    RecordAlreadySettledContext, RecordAlreadySettledFromRecordParamsOverrides,
    SettledRecordConflictSource, SupersededFencingTokenContextOverrides,
    build_idempotency_store_error, build_lease_lapsed_context, build_live_lease_conflict_context,
    build_record_already_settled_from_record_params, build_superseded_fencing_token_context,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, CheckpointSagaRunRequestOverrides, IdempotencyStoreInput,
    IdempotencyStoreOutput, IdempotencyStorePayloadOverrides, IdempotencyStorePortParamsOverrides,
    LapsedRecordEntry, LapsedRecordFilterOverrides, ListLapsedRecordsRequestOverrides,
    SagaCheckpointTransition, build_acquire_stage_lease_request, build_checkpoint_saga_run_request,
    build_idempotency_store_payload, build_idempotency_store_port_params,
    build_lapsed_record_filter, build_list_lapsed_records_request,
};

use super::test::invoke_substitute;
use super::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute,
};

fn assert_saga_refusal_eq(
    substitute: &super::IdempotencyStorePortSubstitute,
    params: crate::port::IdempotencyStorePortParams,
    payload: crate::port::IdempotencyStorePayload,
    expected_err: &IdempotencyStoreError,
) -> Result<(), Box<dyn std::error::Error>> {
    let Err(err) = invoke_substitute(substitute, params, payload) else {
        return Err("expected saga refusal".into());
    };
    assert_eq!(&err, expected_err);
    Ok(())
}

/// Covers: XA-03@v2, BRANCH-INVOKE-CHECKPOINT-SAGA-RUN, BRANCH-INVOKE-LIVE-OR-LAPSED-LEASE-CONFLICT
/// Contract: CheckpointSagaRun enforces InitialGrant token==1, live/lapsed conflicts, FencedUpdate monotonic fencing, ReclaimLapsed token advance, and terminal immutability.
/// Arrange: substitute with lease_duration_millis=5_000 and retention_duration_millis=20_000 and a SagaRun key.
/// Act: attempt InitialGrant with token 2, grant with token 1, attempt live ReclaimLapsed, advance clock past expiry, attempt InitialGrant on lapsed run, reclaim lapsed to token 2, attempt FencedUpdate with stale token 1, transition to Completed with token 2, and attempt FencedUpdate after terminal.
/// Assert: every refusal equals its whole expected outer IdempotencyStoreError, reclaim advances to token 2 with previous_lapsed_token=Some(1), and Completed switches lease_expires to None and retention_expires to Some.
#[test]
fn checkpoint_saga_run_enforces_initial_reclaim_fencing_and_terminal_immutability()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let timing = build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
        lease_duration_millis: Some(5_000),
        retention_duration_millis: Some(20_000),
    });
    let params = build_idempotency_store_port_params(IdempotencyStorePortParamsOverrides {
        plan_params: Some(build_idempotency_store_plan_params(
            IdempotencyStorePlanParamsOverrides {
                timing_policy: Some(timing),
                ..Default::default()
            },
        )),
    });
    let initial = build_saga_run_progress_record(Default::default());
    let run_key = initial.run_key();
    let token_two = FencingToken::initial().advance()?;
    let bad_initial = build_saga_run_progress_record(SagaRunProgressRecordOverrides {
        fencing_token: Some(token_two),
        ..Default::default()
    });
    let completed = build_saga_run_progress_record(SagaRunProgressRecordOverrides {
        fencing_token: Some(token_two),
        lifecycle_state: Some(SagaRunLifecycleState::Completed),
        ..Default::default()
    });
    let expected_ahead_initial_err =
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::SupersededFencingToken(Box::new(
                    build_superseded_fencing_token_context(
                        SupersededFencingTokenContextOverrides {
                            table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                            stage_key: Some(run_key),
                            presented_token: Some(token_two),
                            current_grant: Some(FencingToken::initial()),
                            ..Default::default()
                        },
                    ),
                )),
            )),
            ..Default::default()
        });
    let expected_live_reclaim_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(Box::new(
                build_live_lease_conflict_context(LiveLeaseConflictContextOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                    stage_key: Some(run_key),
                    active_fencing_token: Some(FencingToken::initial()),
                    lease_expires_at_unix_millis: Some(1_700_000_005_500),
                    ..Default::default()
                }),
            )),
        )),
        ..Default::default()
    });
    let expected_lapsed_initial_err =
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::LeaseLapsed(Box::new(build_lease_lapsed_context(
                    LeaseLapsedContextOverrides {
                        table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                        stage_key: Some(run_key),
                        lapsed_fencing_token: Some(FencingToken::initial()),
                        lease_expires_at_unix_millis: Some(1_700_000_005_500),
                        observed_at_unix_millis: Some(1_700_000_005_500),
                        ..Default::default()
                    },
                ))),
            )),
            ..Default::default()
        });
    let expected_stale_update_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::SupersededFencingToken(Box::new(
                build_superseded_fencing_token_context(SupersededFencingTokenContextOverrides {
                    table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
                    stage_key: Some(run_key),
                    presented_token: Some(FencingToken::initial()),
                    current_grant: Some(token_two),
                    ..Default::default()
                }),
            )),
        )),
        ..Default::default()
    });
    let expected_post_terminal_err =
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::RecordAlreadySettled(Box::new(
                    RecordAlreadySettledContext::from_settled_record(
                        build_record_already_settled_from_record_params(
                            RecordAlreadySettledFromRecordParamsOverrides {
                                source: Some(SettledRecordConflictSource::SagaRun(Box::new(
                                    completed.clone(),
                                ))),
                            },
                        ),
                    ),
                )),
            )),
            ..Default::default()
        });

    // Act
    assert_saga_refusal_eq(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::InitialGrant(Box::new(
                        bad_initial,
                    ))),
                }),
            ))),
        }),
        &expected_ahead_initial_err,
    )?;
    let granted_out = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::InitialGrant(Box::new(
                        initial.clone(),
                    ))),
                }),
            ))),
        }),
    )?;
    assert_saga_refusal_eq(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::ReclaimLapsed { run_key }),
                }),
            ))),
        }),
        &expected_live_reclaim_err,
    )?;
    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(5_500),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;
    assert_saga_refusal_eq(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::InitialGrant(Box::new(
                        initial.clone(),
                    ))),
                }),
            ))),
        }),
        &expected_lapsed_initial_err,
    )?;
    let reclaimed_out = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::ReclaimLapsed { run_key }),
                }),
            ))),
        }),
    )?;
    assert_saga_refusal_eq(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::FencedUpdate(Box::new(initial))),
                }),
            ))),
        }),
        &expected_stale_update_err,
    )?;
    let completed_out = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::FencedUpdate(Box::new(
                        completed.clone(),
                    ))),
                }),
            ))),
        }),
    )?;
    assert_saga_refusal_eq(
        &substitute,
        params,
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::FencedUpdate(Box::new(completed))),
                }),
            ))),
        }),
        &expected_post_terminal_err,
    )?;

    // Assert
    let IdempotencyStoreOutput::SagaRunCheckpointed(granted) = granted_out else {
        return Err("expected SagaRunCheckpointed".into());
    };
    assert_eq!(granted.active_fencing_token, FencingToken::initial());
    assert_eq!(
        granted.lease_expires_at_unix_millis,
        Some(1_700_000_005_500)
    );
    assert_eq!(granted.retention_expires_at_unix_millis, None);
    let IdempotencyStoreOutput::SagaRunCheckpointed(reclaimed) = reclaimed_out else {
        return Err("expected SagaRunCheckpointed".into());
    };
    assert_eq!(reclaimed.active_fencing_token, token_two);
    assert_eq!(
        reclaimed.previous_lapsed_token,
        Some(FencingToken::initial())
    );
    let IdempotencyStoreOutput::SagaRunCheckpointed(done) = completed_out else {
        return Err("expected SagaRunCheckpointed".into());
    };
    assert_eq!(
        done.progress_record.lifecycle_state(),
        SagaRunLifecycleState::Completed
    );
    assert_eq!(done.lease_expires_at_unix_millis, None);
    assert_eq!(
        done.retention_expires_at_unix_millis,
        Some(1_700_000_025_500)
    );
    Ok(())
} // checkpoint_saga_run_enforces_initial_reclaim_fencing_and_terminal_immutability

/// Covers: XA-03@v2, BRANCH-INVOKE-LIST-LAPSED-RECORDS
/// Contract: ListLapsedRecords paginates strictly ascending lapsed keys with exact next_cursor semantics, matches all closed LapsedRecordFilter predicates, and fails closed on stage-only predicates when scanning SagaRuns.
/// Arrange: three lapsed stages with distinct deduplication/custody descriptors and one lapsed saga run.
/// Act: paginate stages with batch_limit=2, query with closed LapsedRecordFilter predicates (chain, merkle root, custody scope/class/issuance form), and scan SagaRuns with and without a stage-only filter.
/// Assert: page 1 returns 2 entries with next_cursor=Some(key2), page 2 returns 1 entry with next_cursor=None, descriptor filters match only matching stage entries, SagaRuns without filter returns 1 entry, and SagaRuns with stage-only filter returns 0 entries.
#[test]
fn list_lapsed_records_paginates_and_matches_closed_filters()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let k1 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x41_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..Default::default()
    });
    let k2 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x42_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..Default::default()
    });
    let k3 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x43_u8; CORRELATION_ID_BYTE_LENGTH]),
        ..Default::default()
    });
    let chain_id = Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: std::num::NonZeroU64::MIN,
    });
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let chain_dedup = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::ChainIntent {
            chain_id,
            acting_principal: principal,
            action_kind: IntentActionKind::Lock,
            intent_nonce: build_intent_nonce(Default::default()),
        },
    )?;
    let merkle_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        ..Default::default()
    });
    let merkle_dedup = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::MerkleArtifact {
                artifact_root: merkle_root,
            },
        },
    );
    let reg_dedup = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::RegistryDeployment {
                deployment_id: build_deployment_id(Default::default()),
                entitlement_id: None,
                interval_index: None,
                minimum_tier: SettlementTierIdentifier::Hard,
            },
        },
    );
    for (key, dedup, custody) in [
        (
            k1,
            chain_dedup,
            vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(0),
                    slot_form: Some(SingleUseCustodySlotForm::IssuanceSecret(
                        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                    )),
                    value: None,
                },
            )],
        ),
        (k2, merkle_dedup, Vec::new()),
        (k3, reg_dedup, Vec::new()),
    ] {
        let _ = invoke_substitute(
            &substitute,
            params.clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        stage_key: Some(key),
                        single_use_custody_inputs: Some(custody),
                        deduplication_identity: Some(Some(dedup)),
                        ..Default::default()
                    }),
                ))),
            }),
        )?;
    }
    let saga_rec = build_saga_run_progress_record(Default::default());
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::CheckpointSagaRun(Box::new(
                build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
                    transition: Some(SagaCheckpointTransition::InitialGrant(Box::new(saga_rec))),
                }),
            ))),
        }),
    )?;
    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(5_500),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;

    // Act
    let page1_out = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::ListLapsedRecords(Box::new(
                build_list_lapsed_records_request(ListLapsedRecordsRequestOverrides {
                    batch_limit: Some(2),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let IdempotencyStoreOutput::LapsedRecordsListed(page1) = page1_out else {
        return Err("expected LapsedRecordsListed".into());
    };
    let page2_out = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::ListLapsedRecords(Box::new(
                build_list_lapsed_records_request(ListLapsedRecordsRequestOverrides {
                    batch_limit: Some(2),
                    resume_after_key: Some(page1.next_cursor),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let filter_k1 = build_lapsed_record_filter(LapsedRecordFilterOverrides {
        deduplication_form: Some(Some(ServiceDeduplicationForm::ChainIntentNonce {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })),
        replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::IntentCounter)),
        caip2_namespace: Some(Some(Caip2ChainNamespace::Eip155)),
        principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        custody_scope: Some(Some(SingleUseScope::AssetScope)),
        custody_class: Some(Some(SecretCustodyClass::CustodyProtected)),
        issuance_secret_form: Some(Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset)),
        ..Default::default()
    });
    let filter_k2 = build_lapsed_record_filter(LapsedRecordFilterOverrides {
        deduplication_form: Some(Some(ServiceDeduplicationForm::MerkleArtifactRoot {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        })),
        commitment_scheme: Some(Some(CommitmentSchemeId::CtMerkle512_4kV1)),
        artifact_root: Some(Some(merkle_root)),
        ..Default::default()
    });
    let saga_stage_filter = build_lapsed_record_filter(LapsedRecordFilterOverrides {
        minimum_settlement_tier: Some(Some(SettlementTierIdentifier::Hard)),
        pq_commitment_form: Some(Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)),
        rotation_signer_scheme: Some(Some(SignatureSchemeId::MlDsa87)),
        ..Default::default()
    });

    for (case_name, table_kind, filter, expected_len, expected_stage_key, expected_custody_len) in [
        (
            "chain_and_custody_filter",
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            Some(filter_k1),
            1_usize,
            Some(k1),
            1_usize,
        ),
        (
            "merkle_root_filter",
            IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            Some(filter_k2),
            1_usize,
            Some(k2),
            0_usize,
        ),
        (
            "unfiltered_saga_scan",
            IdempotencyRecordTableKind::SagaRuns,
            None,
            1_usize,
            None,
            0_usize,
        ),
        (
            "stage_predicate_on_saga_fails_closed",
            IdempotencyRecordTableKind::SagaRuns,
            Some(saga_stage_filter),
            0_usize,
            None,
            0_usize,
        ),
    ] {
        let out = invoke_substitute(
            &substitute,
            params.clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::ListLapsedRecords(Box::new(
                    build_list_lapsed_records_request(ListLapsedRecordsRequestOverrides {
                        table_kind: Some(table_kind),
                        filter: Some(filter),
                        ..Default::default()
                    }),
                ))),
            }),
        )?;
        let IdempotencyStoreOutput::LapsedRecordsListed(listed) = out else {
            return Err(format!("{case_name} expected LapsedRecordsListed").into());
        };
        assert_eq!(listed.entries.len(), expected_len, "{case_name}");
        if let Some(expected_key) = expected_stage_key {
            assert!(
                matches!(
                    &listed.entries[0],
                    LapsedRecordEntry::StageLease(s)
                        if s.stage_key == expected_key
                            && s.custodied_slot_summaries.len() == expected_custody_len
                ),
                "{case_name}"
            );
        }
    }

    // Assert
    assert_eq!(page1.entries.len(), 2);
    assert_eq!(page1.next_cursor, Some(k2));
    let IdempotencyStoreOutput::LapsedRecordsListed(page2) = page2_out else {
        return Err("expected LapsedRecordsListed".into());
    };
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.next_cursor, None);
    Ok(())
} // list_lapsed_records_paginates_and_matches_closed_filters
