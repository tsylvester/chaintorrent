//! Reusable `test-support` builders for closed operation input and output envelopes in [`super`].

use crate::declaration::{IdempotencyRecordTableKind, IdempotencyStoreOperationKind};

use super::interface::{IdempotencyStoreInput, IdempotencyStoreOutput};
use super::mock_saga_and_envelopes::{
    ExpiredRecordsPurgedResponseOverrides, LapsedRecordsListedResponseOverrides,
    ListLapsedRecordsRequestOverrides, PurgeExpiredRecordsRequestOverrides,
    build_checkpoint_saga_run_request, build_expired_records_purged_response,
    build_lapsed_records_listed_response, build_list_lapsed_records_request,
    build_purge_expired_records_request, build_saga_run_checkpointed_response,
};
use super::mock_stage::{
    build_acquire_stage_lease_request, build_resume_stage_by_key_request,
    build_stage_lease_or_replay_response, build_stage_resumed_or_replay_response,
};
use super::mock_stage_settle_and_claim::{
    build_claim_single_use_outputs_request, build_renew_stage_lease_request,
    build_settle_stage_outcome_request, build_single_use_outputs_claimed_response,
    build_stage_lease_renewed_response, build_stage_outcome_settled_response,
};

/// Optional field overrides for [`build_idempotency_store_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreInputOverrides {
    /// Optional target [`IdempotencyStoreOperationKind`] selecting a matching default input variant.
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional target [`IdempotencyRecordTableKind`] for table-parameterized scan and purge requests.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional explicit move-only [`IdempotencyStoreInput`].
    pub input: Option<IdempotencyStoreInput>,
}

/// Builds a valid move-only [`IdempotencyStoreInput`].
#[must_use]
pub fn build_idempotency_store_input(
    overrides: IdempotencyStoreInputOverrides,
) -> IdempotencyStoreInput {
    if let Some(explicit) = overrides.input {
        return explicit;
    }
    let table_kind = overrides
        .table_kind
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    match overrides
        .operation_kind
        .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease)
    {
        IdempotencyStoreOperationKind::AcquireStageLease => {
            IdempotencyStoreInput::AcquireStageLease(Box::new(build_acquire_stage_lease_request(
                Default::default(),
            )))
        }
        IdempotencyStoreOperationKind::ResumeStageByKey => IdempotencyStoreInput::ResumeStageByKey(
            Box::new(build_resume_stage_by_key_request(Default::default())),
        ),
        IdempotencyStoreOperationKind::RenewStageLease => IdempotencyStoreInput::RenewStageLease(
            build_renew_stage_lease_request(Default::default()),
        ),
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            IdempotencyStoreInput::SettleStageOutcome(Box::new(build_settle_stage_outcome_request(
                Default::default(),
            )))
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                build_claim_single_use_outputs_request(Default::default()),
            ))
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun => {
            IdempotencyStoreInput::CheckpointSagaRun(Box::new(build_checkpoint_saga_run_request(
                Default::default(),
            )))
        }
        IdempotencyStoreOperationKind::ListLapsedRecords => {
            IdempotencyStoreInput::ListLapsedRecords(Box::new(build_list_lapsed_records_request(
                ListLapsedRecordsRequestOverrides {
                    table_kind: Some(table_kind),
                    ..Default::default()
                },
            )))
        }
        IdempotencyStoreOperationKind::PurgeExpiredRecords => {
            IdempotencyStoreInput::PurgeExpiredRecords(build_purge_expired_records_request(
                PurgeExpiredRecordsRequestOverrides {
                    table_kind: Some(table_kind),
                    batch_limit: None,
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_idempotency_store_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreOutputOverrides {
    /// Optional target [`IdempotencyStoreOperationKind`] selecting a matching default output variant.
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional target [`IdempotencyRecordTableKind`] for table-parameterized scan and purge responses.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional explicit move-only [`IdempotencyStoreOutput`].
    pub output: Option<IdempotencyStoreOutput>,
}

/// Builds a valid move-only [`IdempotencyStoreOutput`].
#[must_use]
pub fn build_idempotency_store_output(
    overrides: IdempotencyStoreOutputOverrides,
) -> IdempotencyStoreOutput {
    if let Some(explicit) = overrides.output {
        return explicit;
    }
    let table_kind = overrides
        .table_kind
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    match overrides
        .operation_kind
        .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease)
    {
        IdempotencyStoreOperationKind::AcquireStageLease => {
            IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                build_stage_lease_or_replay_response(Default::default()),
            ))
        }
        IdempotencyStoreOperationKind::ResumeStageByKey => {
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                build_stage_resumed_or_replay_response(Default::default()),
            ))
        }
        IdempotencyStoreOperationKind::RenewStageLease => {
            IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
                Default::default(),
            )))
        }
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                build_stage_outcome_settled_response(Default::default()),
            ))
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
                build_single_use_outputs_claimed_response(Default::default()),
            ))
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun => {
            IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(
                build_saga_run_checkpointed_response(Default::default()),
            ))
        }
        IdempotencyStoreOperationKind::ListLapsedRecords => {
            IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
                build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
                    table_kind: Some(table_kind),
                    ..Default::default()
                }),
            ))
        }
        IdempotencyStoreOperationKind::PurgeExpiredRecords => {
            IdempotencyStoreOutput::ExpiredRecordsPurged(build_expired_records_purged_response(
                ExpiredRecordsPurgedResponseOverrides {
                    table_kind: Some(table_kind),
                    ..Default::default()
                },
            ))
        }
    }
}
