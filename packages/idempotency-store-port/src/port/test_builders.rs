//! Unit tests proving `test-support` builder coherence and field-override fidelity across all eight `IdempotencyStoreOperationKind::ALL` operations in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, build_merkle_root};

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStoreInputFormOverrides,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, SagaRunLifecycleState,
    SagaRunProgressRecordOverrides, ServiceDeduplicationForm, build_idempotency_store_input_form,
    build_saga_run_progress_record,
};

use super::interface::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, LapsedRecordEntry,
    SagaCheckpointTransition, StageLeaseAcquisitionDecision, StageResumeDecision,
};
use super::mock::{
    CheckpointSagaRunRequestOverrides, ClaimSingleUseOutputsRequestOverrides,
    CustodyCommitConfirmationOverrides, ExpiredRecordsPurgedResponseOverrides,
    IdempotencyStoreInputOverrides, IdempotencyStoreOutputOverrides,
    IdempotencyStorePayloadOverrides, LapsedRecordEntryOverrides, LapsedRecordFilterOverrides,
    LapsedRecordsListedResponseOverrides, LapsedSagaRunSummaryOverrides,
    LapsedStageLeaseSummaryOverrides, ListLapsedRecordsRequestOverrides,
    PurgeExpiredRecordsRequestOverrides, ResumeStageByKeyRequestOverrides,
    SagaCheckpointTransitionOverrides, SagaRunCheckpointedResponseOverrides,
    SettledStageReplayOverrides, StageLeaseAcquisitionDecisionOverrides, StageLeaseGrantOverrides,
    StageLeaseOrReplayResponseOverrides, StageResumeDecisionOverrides,
    build_checkpoint_saga_run_request, build_claim_single_use_outputs_request,
    build_custody_commit_confirmation, build_expired_records_purged_response,
    build_idempotency_store_input, build_idempotency_store_output, build_idempotency_store_payload,
    build_lapsed_record_entry, build_lapsed_record_filter, build_lapsed_records_listed_response,
    build_lapsed_saga_run_summary, build_lapsed_stage_lease_summary,
    build_list_lapsed_records_request, build_purge_expired_records_request,
    build_resume_stage_by_key_request, build_saga_checkpoint_transition,
    build_saga_run_checkpointed_response, build_settled_stage_replay,
    build_stage_lease_acquisition_decision, build_stage_lease_grant,
    build_stage_lease_or_replay_response, build_stage_resume_decision,
};

const fn input_operation_kind(input: &IdempotencyStoreInput) -> IdempotencyStoreOperationKind {
    match input {
        IdempotencyStoreInput::AcquireStageLease(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreInput::ResumeStageByKey(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreInput::RenewStageLease(_) => IdempotencyStoreOperationKind::RenewStageLease,
        IdempotencyStoreInput::SettleStageOutcome(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreInput::ClaimSingleUseOutputs(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreInput::CheckpointSagaRun(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreInput::ListLapsedRecords(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreInput::PurgeExpiredRecords(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

fn payload_matches_operation(
    payload: &IdempotencyStorePayload,
    expected_op: IdempotencyStoreOperationKind,
) -> bool {
    if input_operation_kind(&payload.input) != expected_op {
        return false;
    }
    match &payload.input_form {
        IdempotencyStoreInputForm::AcquireStageLease { scope_kind, .. } => {
            matches!(
                &payload.input,
                IdempotencyStoreInput::AcquireStageLease(req)
                    if *scope_kind == req.stage_key.scope_kind()
            )
        }
        IdempotencyStoreInputForm::ResumeStageByKey { scope_kind, .. } => {
            matches!(
                &payload.input,
                IdempotencyStoreInput::ResumeStageByKey(req)
                    if *scope_kind == req.stage_key.scope_kind()
            )
        }
        IdempotencyStoreInputForm::RenewStageLease { scope_kind } => {
            matches!(
                &payload.input,
                IdempotencyStoreInput::RenewStageLease(req)
                    if *scope_kind == req.stage_key.scope_kind()
            )
        }
        IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind,
            record_version,
            ..
        } => {
            matches!(
                &payload.input,
                IdempotencyStoreInput::SettleStageOutcome(req)
                    if *scope_kind == req.outcome_record.stage_key().scope_kind()
                        && *record_version == req.outcome_record.record_version()
            )
        }
        IdempotencyStoreInputForm::ClaimSingleUseOutputs { scope_kind, .. } => {
            matches!(
                &payload.input,
                IdempotencyStoreInput::ClaimSingleUseOutputs(req)
                    if *scope_kind == req.stage_key.scope_kind() && !req.requested_slots.is_empty()
            )
        }
        IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind,
            record_version,
            ..
        } => {
            matches!(
                &payload.input,
                IdempotencyStoreInput::CheckpointSagaRun(_)
                    if *scope_kind == IdempotencyScopeKind::SagaRun
                        && *record_version == SettlementOutcomeRecordVersion::V1
            )
        }
        IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind,
            max_records,
        } => {
            matches!(
                &payload.input,
                IdempotencyStoreInput::ListLapsedRecords(req)
                    if *table_kind == req.table_kind && *max_records == req.batch_limit
            )
        }
        IdempotencyStoreInputForm::PurgeExpiredRecords {
            table_kind,
            max_records,
        } => {
            matches!(
                &payload.input,
                IdempotencyStoreInput::PurgeExpiredRecords(req)
                    if *table_kind == req.table_kind && *max_records == req.batch_limit
            )
        }
    }
}

fn output_matches_operation(
    output: &IdempotencyStoreOutput,
    expected_op: IdempotencyStoreOperationKind,
) -> bool {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => {
            expected_op == IdempotencyStoreOperationKind::AcquireStageLease
                && matches!(
                    resp.output_form,
                    IdempotencyStoreOutputForm::StageLeaseOrReplay { .. }
                )
        }
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => {
            expected_op == IdempotencyStoreOperationKind::ResumeStageByKey
                && matches!(
                    resp.output_form,
                    IdempotencyStoreOutputForm::StageResumedOrReplay { .. }
                )
        }
        IdempotencyStoreOutput::StageLeaseRenewed(resp) => {
            expected_op == IdempotencyStoreOperationKind::RenewStageLease
                && matches!(
                    resp.output_form,
                    IdempotencyStoreOutputForm::StageLeaseRenewed { .. }
                )
        }
        IdempotencyStoreOutput::StageOutcomeSettled(resp) => {
            expected_op == IdempotencyStoreOperationKind::SettleStageOutcome
                && matches!(
                    resp.output_form,
                    IdempotencyStoreOutputForm::StageOutcomeSettled { .. }
                )
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(resp) => {
            expected_op == IdempotencyStoreOperationKind::ClaimSingleUseOutputs
                && matches!(
                    resp.output_form,
                    IdempotencyStoreOutputForm::SingleUseOutputsClaimed { .. }
                )
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(resp) => {
            expected_op == IdempotencyStoreOperationKind::CheckpointSagaRun
                && matches!(
                    resp.output_form,
                    IdempotencyStoreOutputForm::SagaRunCheckpointed { .. }
                )
        }
        IdempotencyStoreOutput::LapsedRecordsListed(resp) => {
            expected_op == IdempotencyStoreOperationKind::ListLapsedRecords
                && matches!(
                    resp.output_form,
                    IdempotencyStoreOutputForm::LapsedRecordsListed { table_kind, .. }
                        if table_kind == resp.table_kind
                )
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(resp) => {
            expected_op == IdempotencyStoreOperationKind::PurgeExpiredRecords
                && matches!(
                    resp.output_form,
                    IdempotencyStoreOutputForm::ExpiredRecordsPurged { table_kind, .. }
                        if table_kind == resp.table_kind
                )
        }
    }
}

/// Covers: XA-03
/// Contract: Every `test-support` struct and closed-enum builder in `mock.rs` constructs coherent valid boundary payloads, requests, filters, transitions, summaries, and responses across all eight `IdempotencyStoreOperationKind::ALL` operations.
/// Arrange: all eight `IdempotencyStoreOperationKind::ALL` variants, both `IdempotencyRecordTableKind::ALL` tables, key-only `SagaCheckpointTransition::ReclaimLapsed`, terminal `SagaRunLifecycleState::Completed`, settled replay decisions, and a fully populated 12-field `LapsedRecordFilter`.
/// Act: invoke `build_idempotency_store_input`, `build_idempotency_store_payload` (from input and from form), `build_idempotency_store_output`, and the stage, saga, scan, and purge builders.
/// Assert: every operation's `(input_form, input)` and `(output_form, output)` agree on scope, table, version, and batch bounds; `CustodyCommitConfirmation` aligns `encrypted_at_rest` with `slot_form`; `StageLeaseGrant` advances `active_fencing_token` to `2` from `previous_lapsed_token`; `SettledStageReplay`, `StageLeaseOrReplayResponse`, and `StageResumeDecision` align `output_slot_statuses` and `SettledReplay` arms; `ResumeStageByKeyRequest` defaults to `StageExecution` scope and `ClaimSingleUseOutputsRequest` defaults to `1` slot; `ReclaimLapsed` carries `run_key` and terminal `SagaRunCheckpointedResponse` emits `retention_expires_at_unix_millis` with `lease_expires_at_unix_millis == None`; all `12` `LapsedRecordFilter` fields preserve overrides; and `LapsedStageLeaseSummary`, `LapsedSagaRunSummary`, `LapsedRecordEntry`, and `SagaRuns` list and purge builders align table defaults and preserve cursor, batch, count, and continuation overrides.
#[test]
fn builders_construct_coherent_requests_payloads_and_outputs_across_all_eight_operations() {
    // Arrange
    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x55_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x66_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let artifact_root = build_merkle_root(Default::default());
    let filter_overrides = LapsedRecordFilterOverrides {
        deduplication_form: Some(Some(ServiceDeduplicationForm::HostScopedLabel)),
        replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::RotationCounter)),
        caip2_namespace: Some(Some(Caip2ChainNamespace::ChainPq)),
        principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
        minimum_settlement_tier: Some(Some(SettlementTierIdentifier::Hard)),
        pq_commitment_form: Some(Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)),
        rotation_signer_scheme: Some(Some(SignatureSchemeId::MlDsa87)),
        commitment_scheme: Some(Some(CommitmentSchemeId::CtMerkle512_4kV1)),
        artifact_root: Some(Some(artifact_root)),
        custody_scope: Some(Some(SingleUseScope::AssetScope)),
        custody_class: Some(Some(SecretCustodyClass::CustodyProtected)),
        issuance_secret_form: Some(Some(IssuanceSecretFormDescriptor::C12MpCat5Asset)),
    };

    // Act
    let operation_samples = IdempotencyStoreOperationKind::ALL.map(|op| {
        let input = build_idempotency_store_input(IdempotencyStoreInputOverrides {
            operation_kind: Some(op),
            table_kind: None,
            input: None,
        });
        let payload_from_input =
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(input),
            });
        let input_form = build_idempotency_store_input_form(IdempotencyStoreInputFormOverrides {
            operation_kind: Some(op),
            table_kind: None,
            form: None,
        });
        let payload_from_form = build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: Some(input_form),
            input: None,
        });
        let output = build_idempotency_store_output(IdempotencyStoreOutputOverrides {
            operation_kind: Some(op),
            table_kind: None,
            output: None,
        });
        (op, payload_from_input, payload_from_form, output)
    });
    let public_confirm = build_custody_commit_confirmation(CustodyCommitConfirmationOverrides {
        slot_index: Some(2_u16),
        encrypted_at_rest: Some(false),
        ..Default::default()
    });
    let grant = build_stage_lease_grant(StageLeaseGrantOverrides {
        previous_lapsed_token: Some(Some(FencingToken::initial())),
        custody_confirmations: Some(vec![public_confirm]),
        ..Default::default()
    });
    let replay = build_settled_stage_replay(SettledStageReplayOverrides::default());
    let lease_or_replay =
        build_stage_lease_or_replay_response(StageLeaseOrReplayResponseOverrides {
            output_form: None,
            decision: Some(build_stage_lease_acquisition_decision(
                StageLeaseAcquisitionDecisionOverrides {
                    decision: Some(StageLeaseAcquisitionDecision::SettledReplay(Box::new(
                        replay.clone(),
                    ))),
                },
            )),
        });
    let resume_req = build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides::default());
    let resume_decision = build_stage_resume_decision(StageResumeDecisionOverrides {
        decision: Some(StageResumeDecision::SettledReplay(Box::new(replay.clone()))),
    });
    let claim_req =
        build_claim_single_use_outputs_request(ClaimSingleUseOutputsRequestOverrides::default());
    let reclaim_saga_req = build_checkpoint_saga_run_request(CheckpointSagaRunRequestOverrides {
        transition: Some(build_saga_checkpoint_transition(
            SagaCheckpointTransitionOverrides {
                transition: Some(SagaCheckpointTransition::ReclaimLapsed {
                    run_key: saga_run_key,
                }),
            },
        )),
    });
    let terminal_saga_resp =
        build_saga_run_checkpointed_response(SagaRunCheckpointedResponseOverrides {
            progress_record: Some(build_saga_run_progress_record(
                SagaRunProgressRecordOverrides {
                    lifecycle_state: Some(SagaRunLifecycleState::Completed),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let filter = build_lapsed_record_filter(filter_overrides);
    let stage_lapsed_summary =
        build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides::default());
    let saga_lapsed_summary =
        build_lapsed_saga_run_summary(LapsedSagaRunSummaryOverrides::default());
    let saga_entry = build_lapsed_record_entry(LapsedRecordEntryOverrides {
        table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
        entry: None,
    });
    let saga_list_req = build_list_lapsed_records_request(ListLapsedRecordsRequestOverrides {
        table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
        batch_limit: Some(16_u16),
        resume_after_key: Some(Some(saga_run_key)),
        filter: Some(Some(filter)),
    });
    let saga_list_resp =
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
            next_cursor: Some(Some(saga_run_key)),
            ..Default::default()
        });
    let saga_purge_req = build_purge_expired_records_request(PurgeExpiredRecordsRequestOverrides {
        table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
        batch_limit: Some(32_u16),
    });
    let saga_purge_resp =
        build_expired_records_purged_response(ExpiredRecordsPurgedResponseOverrides {
            table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
            purged_record_count: Some(4_u16),
            erased_encrypted_slot_count: Some(9_u32),
            has_more_expired: Some(true),
            ..Default::default()
        });

    // Assert
    for (op, payload_from_input, payload_from_form, output) in &operation_samples {
        assert!(
            payload_matches_operation(payload_from_input, *op),
            "payload_from_input mismatch for {}",
            op.name()
        );
        assert!(
            payload_matches_operation(payload_from_form, *op),
            "payload_from_form mismatch for {}",
            op.name()
        );
        assert!(
            output_matches_operation(output, *op),
            "output mismatch for {}",
            op.name()
        );
    }
    assert!(!public_confirm.encrypted_at_rest);
    assert!(!public_confirm.slot_form.requires_at_rest_encryption());
    assert_eq!(grant.active_fencing_token.sequence(), 2_u64);
    assert_eq!(
        replay.output_slot_statuses.len(),
        replay.outcome_record.output_slot_declarations().len()
    );
    assert!(matches!(
        lease_or_replay.decision,
        StageLeaseAcquisitionDecision::SettledReplay(_)
    ));
    assert_eq!(
        resume_req.stage_key.scope_kind(),
        IdempotencyScopeKind::StageExecution
    );
    assert!(matches!(
        resume_decision,
        StageResumeDecision::SettledReplay(_)
    ));
    assert_eq!(claim_req.requested_slots.len(), 1);
    assert_eq!(
        reclaim_saga_req.transition,
        SagaCheckpointTransition::ReclaimLapsed {
            run_key: saga_run_key,
        }
    );
    assert_eq!(terminal_saga_resp.lease_expires_at_unix_millis, None);
    assert!(
        terminal_saga_resp
            .retention_expires_at_unix_millis
            .is_some()
    );
    assert_eq!(
        filter.deduplication_form,
        Some(ServiceDeduplicationForm::HostScopedLabel)
    );
    assert_eq!(
        filter.replay_keying_mode,
        Some(ReplayKeyingModeIdentifier::RotationCounter)
    );
    assert_eq!(filter.caip2_namespace, Some(Caip2ChainNamespace::ChainPq));
    assert_eq!(
        filter.principal_form,
        Some(PrincipalIdFormDescriptor::ProtocolBytes64)
    );
    assert_eq!(
        filter.minimum_settlement_tier,
        Some(SettlementTierIdentifier::Hard)
    );
    assert_eq!(
        filter.pq_commitment_form,
        Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
    );
    assert_eq!(
        filter.rotation_signer_scheme,
        Some(SignatureSchemeId::MlDsa87)
    );
    assert_eq!(
        filter.commitment_scheme,
        Some(CommitmentSchemeId::CtMerkle512_4kV1)
    );
    assert_eq!(filter.artifact_root, Some(artifact_root));
    assert_eq!(filter.custody_scope, Some(SingleUseScope::AssetScope));
    assert_eq!(
        filter.custody_class,
        Some(SecretCustodyClass::CustodyProtected)
    );
    assert_eq!(
        filter.issuance_secret_form,
        Some(IssuanceSecretFormDescriptor::C12MpCat5Asset)
    );
    assert_eq!(
        stage_lapsed_summary.lapsed_fencing_token,
        FencingToken::initial()
    );
    assert_eq!(
        saga_lapsed_summary.progress_record.run_key().scope_kind(),
        IdempotencyScopeKind::SagaRun
    );
    assert!(matches!(saga_entry, LapsedRecordEntry::SagaRun(_)));
    assert_eq!(saga_list_req.filter, Some(filter));
    assert_eq!(saga_list_resp.next_cursor, Some(saga_run_key));
    assert_eq!(saga_purge_req.batch_limit, 32_u16);
    assert_eq!(saga_purge_resp.purged_record_count, 4_u16);
    assert_eq!(saga_purge_resp.erased_encrypted_slot_count, 9_u32);
    assert!(saga_purge_resp.has_more_expired);
} // builders_construct_coherent_requests_payloads_and_outputs_across_all_eight_operations
