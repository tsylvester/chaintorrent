//! Reusable `test-support` builders for run-level `saga_runs` checkpoint, bounded lapsed-record discovery, and bounded retention purge types in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOutputForm, SagaRunLifecycleState,
    SagaRunProgressRecord, ServiceDeduplicationForm, build_idempotency_namespace,
    build_saga_run_progress_record,
};
use crate::error::{DeduplicationDescriptorSummary, RecoveredSingleUseSlotSummary};

use super::interface::{
    CheckpointSagaRunRequest, ExpiredRecordsPurgedResponse, LapsedRecordEntry, LapsedRecordFilter,
    LapsedRecordsListedResponse, LapsedSagaRunSummary, LapsedStageLeaseSummary,
    ListLapsedRecordsRequest, PurgeExpiredRecordsRequest, SagaCheckpointTransition,
    SagaRunCheckpointedResponse,
};
use super::mock_stage::build_stage_only_key;

const DEFAULT_SCAN_BATCH_LIMIT: u16 = 64;
const DEFAULT_LEASE_DURATION_MILLIS: u64 = 5_000;
const DEFAULT_RETENTION_DURATION_MILLIS: u64 = 86_400_000;
const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;
const DEFAULT_PURGED_AT_UNIX_MILLIS: u64 = 1_700_086_405_000;

/// Optional field overrides for [`build_saga_checkpoint_transition`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaCheckpointTransitionOverrides {
    /// Optional explicit [`SagaCheckpointTransition`].
    pub transition: Option<SagaCheckpointTransition>,
}

/// Builds a valid [`SagaCheckpointTransition`].
#[must_use]
pub fn build_saga_checkpoint_transition(
    overrides: SagaCheckpointTransitionOverrides,
) -> SagaCheckpointTransition {
    overrides.transition.unwrap_or_else(|| {
        SagaCheckpointTransition::InitialGrant(Box::new(build_saga_run_progress_record(
            Default::default(),
        )))
    })
}

/// Optional field overrides for [`build_checkpoint_saga_run_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckpointSagaRunRequestOverrides {
    /// Optional replacement [`SagaCheckpointTransition`].
    pub transition: Option<SagaCheckpointTransition>,
}

/// Builds a valid [`CheckpointSagaRunRequest`].
#[must_use]
pub fn build_checkpoint_saga_run_request(
    overrides: CheckpointSagaRunRequestOverrides,
) -> CheckpointSagaRunRequest {
    CheckpointSagaRunRequest {
        transition: overrides
            .transition
            .unwrap_or_else(|| build_saga_checkpoint_transition(Default::default())),
    }
}

/// Optional field overrides for [`build_saga_run_checkpointed_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaRunCheckpointedResponseOverrides {
    /// Optional replacement [`IdempotencyStoreOutputForm`].
    pub output_form: Option<IdempotencyStoreOutputForm>,
    /// Optional replacement [`SagaRunProgressRecord`].
    pub progress_record: Option<SagaRunProgressRecord>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional explicit `Option<FencingToken>` for `previous_lapsed_token`.
    pub previous_lapsed_token: Option<Option<FencingToken>>,
    /// Optional explicit `Option<u64>` for `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<Option<u64>>,
    /// Optional explicit `Option<u64>` for `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<Option<u64>>,
}

/// Builds a valid [`SagaRunCheckpointedResponse`] aligned with `progress_record.lifecycle_state()`.
#[must_use]
pub fn build_saga_run_checkpointed_response(
    overrides: SagaRunCheckpointedResponseOverrides,
) -> SagaRunCheckpointedResponse {
    let progress_record = overrides
        .progress_record
        .unwrap_or_else(|| build_saga_run_progress_record(Default::default()));
    let active_fencing_token = overrides
        .active_fencing_token
        .unwrap_or_else(|| progress_record.fencing_token());
    let is_terminal = match progress_record.lifecycle_state() {
        SagaRunLifecycleState::Completed | SagaRunLifecycleState::CompensatedAborted => true,
        SagaRunLifecycleState::ExecutingForward
        | SagaRunLifecycleState::CompensatingReverse
        | SagaRunLifecycleState::Finalizing
        | SagaRunLifecycleState::EscalatedUnresolvable => false,
    };
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            if is_terminal {
                None
            } else {
                Some(
                    progress_record
                        .updated_at_unix_millis()
                        .saturating_add(DEFAULT_LEASE_DURATION_MILLIS),
                )
            }
        });
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or_else(|| {
            if is_terminal {
                Some(
                    progress_record
                        .updated_at_unix_millis()
                        .saturating_add(DEFAULT_RETENTION_DURATION_MILLIS),
                )
            } else {
                None
            }
        });
    let output_form = overrides.output_form.unwrap_or_else(|| {
        let compensable_stage_count = u16::try_from(progress_record.compensable_stages().len())
            .expect("SagaRunProgressRecord compensable_stages bounded to 64 fits in u16");
        IdempotencyStoreOutputForm::SagaRunCheckpointed {
            namespace: progress_record.namespace().clone(),
            scope_kind: progress_record.run_key().scope_kind(),
            record_version: progress_record.record_version(),
            compensable_stage_count,
        }
    });
    SagaRunCheckpointedResponse {
        output_form,
        progress_record,
        active_fencing_token,
        previous_lapsed_token: overrides.previous_lapsed_token.unwrap_or(None),
        lease_expires_at_unix_millis,
        retention_expires_at_unix_millis,
    }
}

/// Optional field overrides for [`build_lapsed_record_filter`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LapsedRecordFilterOverrides {
    /// Optional explicit `Option<ServiceDeduplicationForm>`.
    pub deduplication_form: Option<Option<ServiceDeduplicationForm>>,
    /// Optional explicit `Option<ReplayKeyingModeIdentifier>`.
    pub replay_keying_mode: Option<Option<ReplayKeyingModeIdentifier>>,
    /// Optional explicit `Option<Caip2ChainNamespace>`.
    pub caip2_namespace: Option<Option<Caip2ChainNamespace>>,
    /// Optional explicit `Option<PrincipalIdFormDescriptor>`.
    pub principal_form: Option<Option<PrincipalIdFormDescriptor>>,
    /// Optional explicit `Option<SettlementTierIdentifier>`.
    pub minimum_settlement_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional explicit `Option<PqKeyCommitmentFormDescriptor>`.
    pub pq_commitment_form: Option<Option<PqKeyCommitmentFormDescriptor>>,
    /// Optional explicit `Option<SignatureSchemeId>`.
    pub rotation_signer_scheme: Option<Option<SignatureSchemeId>>,
    /// Optional explicit `Option<CommitmentSchemeId>`.
    pub commitment_scheme: Option<Option<CommitmentSchemeId>>,
    /// Optional explicit `Option<MerkleRoot>`.
    pub artifact_root: Option<Option<MerkleRoot>>,
    /// Optional explicit `Option<SingleUseScope>`.
    pub custody_scope: Option<Option<SingleUseScope>>,
    /// Optional explicit `Option<SecretCustodyClass>`.
    pub custody_class: Option<Option<SecretCustodyClass>>,
    /// Optional explicit `Option<IssuanceSecretFormDescriptor>`.
    pub issuance_secret_form: Option<Option<IssuanceSecretFormDescriptor>>,
}

/// Builds a valid [`LapsedRecordFilter`].
#[must_use]
pub fn build_lapsed_record_filter(overrides: LapsedRecordFilterOverrides) -> LapsedRecordFilter {
    LapsedRecordFilter {
        deduplication_form: overrides.deduplication_form.unwrap_or(None),
        replay_keying_mode: overrides.replay_keying_mode.unwrap_or(None),
        caip2_namespace: overrides.caip2_namespace.unwrap_or(None),
        principal_form: overrides.principal_form.unwrap_or(None),
        minimum_settlement_tier: overrides.minimum_settlement_tier.unwrap_or(None),
        pq_commitment_form: overrides.pq_commitment_form.unwrap_or(None),
        rotation_signer_scheme: overrides.rotation_signer_scheme.unwrap_or(None),
        commitment_scheme: overrides.commitment_scheme.unwrap_or(None),
        artifact_root: overrides.artifact_root.unwrap_or(None),
        custody_scope: overrides.custody_scope.unwrap_or(None),
        custody_class: overrides.custody_class.unwrap_or(None),
        issuance_secret_form: overrides.issuance_secret_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_list_lapsed_records_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListLapsedRecordsRequestOverrides {
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement `batch_limit`.
    pub batch_limit: Option<u16>,
    /// Optional explicit `Option<StageIdempotencyKey>` for `resume_after_key`.
    pub resume_after_key: Option<Option<StageIdempotencyKey>>,
    /// Optional explicit `Option<LapsedRecordFilter>` for `filter`.
    pub filter: Option<Option<LapsedRecordFilter>>,
}

/// Builds a valid [`ListLapsedRecordsRequest`].
#[must_use]
pub fn build_list_lapsed_records_request(
    overrides: ListLapsedRecordsRequestOverrides,
) -> ListLapsedRecordsRequest {
    ListLapsedRecordsRequest {
        table_kind: overrides
            .table_kind
            .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        batch_limit: overrides.batch_limit.unwrap_or(DEFAULT_SCAN_BATCH_LIMIT),
        resume_after_key: overrides.resume_after_key.unwrap_or(None),
        filter: overrides.filter.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_lapsed_stage_lease_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedStageLeaseSummaryOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `lapsed_fencing_token`.
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional explicit `Option<DeduplicationDescriptorSummary>`.
    pub deduplication_summary: Option<Option<DeduplicationDescriptorSummary>>,
    /// Optional replacement `Vec<RecoveredSingleUseSlotSummary>`.
    pub custodied_slot_summaries: Option<Vec<RecoveredSingleUseSlotSummary>>,
}

/// Builds a valid [`LapsedStageLeaseSummary`].
#[must_use]
pub fn build_lapsed_stage_lease_summary(
    overrides: LapsedStageLeaseSummaryOverrides,
) -> LapsedStageLeaseSummary {
    let stage_key = build_stage_only_key(overrides.stage_key);
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            stage_key
                .issued_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    LapsedStageLeaseSummary {
        stage_key,
        lapsed_fencing_token: overrides
            .lapsed_fencing_token
            .unwrap_or_else(FencingToken::initial),
        lease_expires_at_unix_millis,
        input_fingerprint: overrides
            .input_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        deduplication_summary: overrides.deduplication_summary.unwrap_or(None),
        custodied_slot_summaries: overrides.custodied_slot_summaries.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_lapsed_saga_run_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedSagaRunSummaryOverrides {
    /// Optional replacement [`SagaRunProgressRecord`].
    pub progress_record: Option<SagaRunProgressRecord>,
    /// Optional replacement `lapsed_fencing_token`.
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`LapsedSagaRunSummary`].
#[must_use]
pub fn build_lapsed_saga_run_summary(
    overrides: LapsedSagaRunSummaryOverrides,
) -> LapsedSagaRunSummary {
    let progress_record = overrides
        .progress_record
        .unwrap_or_else(|| build_saga_run_progress_record(Default::default()));
    let lapsed_fencing_token = overrides
        .lapsed_fencing_token
        .unwrap_or_else(|| progress_record.fencing_token());
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            progress_record
                .updated_at_unix_millis()
                .saturating_add(DEFAULT_LEASE_DURATION_MILLIS)
        });
    LapsedSagaRunSummary {
        progress_record,
        lapsed_fencing_token,
        lease_expires_at_unix_millis,
    }
}

/// Optional field overrides for [`build_lapsed_record_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedRecordEntryOverrides {
    /// Optional target [`IdempotencyRecordTableKind`] selecting a matching default entry arm.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional explicit [`LapsedRecordEntry`].
    pub entry: Option<LapsedRecordEntry>,
}

/// Builds a valid [`LapsedRecordEntry`].
#[must_use]
pub fn build_lapsed_record_entry(overrides: LapsedRecordEntryOverrides) -> LapsedRecordEntry {
    if let Some(explicit) = overrides.entry {
        return explicit;
    }
    match overrides
        .table_kind
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes)
    {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => LapsedRecordEntry::StageLease(
            Box::new(build_lapsed_stage_lease_summary(Default::default())),
        ),
        IdempotencyRecordTableKind::SagaRuns => {
            LapsedRecordEntry::SagaRun(Box::new(build_lapsed_saga_run_summary(Default::default())))
        }
    }
}

/// Optional field overrides for [`build_lapsed_records_listed_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedRecordsListedResponseOverrides {
    /// Optional replacement [`IdempotencyStoreOutputForm`].
    pub output_form: Option<IdempotencyStoreOutputForm>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement `Vec<LapsedRecordEntry>`.
    pub entries: Option<Vec<LapsedRecordEntry>>,
    /// Optional explicit `Option<StageIdempotencyKey>` for `next_cursor`.
    pub next_cursor: Option<Option<StageIdempotencyKey>>,
}

/// Builds a valid [`LapsedRecordsListedResponse`].
#[must_use]
pub fn build_lapsed_records_listed_response(
    overrides: LapsedRecordsListedResponseOverrides,
) -> LapsedRecordsListedResponse {
    let table_kind = overrides
        .table_kind
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    let output_form =
        overrides
            .output_form
            .unwrap_or_else(|| IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace: build_idempotency_namespace(Default::default()),
                table_kind,
                max_records: DEFAULT_SCAN_BATCH_LIMIT,
            });
    let entries = overrides.entries.unwrap_or_else(|| {
        vec![build_lapsed_record_entry(LapsedRecordEntryOverrides {
            table_kind: Some(table_kind),
            entry: None,
        })]
    });
    LapsedRecordsListedResponse {
        output_form,
        table_kind,
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        entries,
        next_cursor: overrides.next_cursor.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_purge_expired_records_request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PurgeExpiredRecordsRequestOverrides {
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement `batch_limit`.
    pub batch_limit: Option<u16>,
}

/// Builds a valid [`PurgeExpiredRecordsRequest`].
#[must_use]
pub fn build_purge_expired_records_request(
    overrides: PurgeExpiredRecordsRequestOverrides,
) -> PurgeExpiredRecordsRequest {
    PurgeExpiredRecordsRequest {
        table_kind: overrides
            .table_kind
            .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        batch_limit: overrides.batch_limit.unwrap_or(DEFAULT_SCAN_BATCH_LIMIT),
    }
}

/// Optional field overrides for [`build_expired_records_purged_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpiredRecordsPurgedResponseOverrides {
    /// Optional replacement [`IdempotencyStoreOutputForm`].
    pub output_form: Option<IdempotencyStoreOutputForm>,
    /// Optional replacement [`IdempotencyRecordTableKind`].
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional replacement `purged_at_unix_millis`.
    pub purged_at_unix_millis: Option<u64>,
    /// Optional replacement `purged_record_count`.
    pub purged_record_count: Option<u16>,
    /// Optional replacement `erased_encrypted_slot_count`.
    pub erased_encrypted_slot_count: Option<u32>,
    /// Optional replacement `has_more_expired`.
    pub has_more_expired: Option<bool>,
}

/// Builds a valid [`ExpiredRecordsPurgedResponse`].
#[must_use]
pub fn build_expired_records_purged_response(
    overrides: ExpiredRecordsPurgedResponseOverrides,
) -> ExpiredRecordsPurgedResponse {
    let table_kind = overrides
        .table_kind
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    let output_form =
        overrides
            .output_form
            .unwrap_or_else(|| IdempotencyStoreOutputForm::ExpiredRecordsPurged {
                namespace: build_idempotency_namespace(Default::default()),
                table_kind,
                max_records: DEFAULT_SCAN_BATCH_LIMIT,
            });
    ExpiredRecordsPurgedResponse {
        output_form,
        table_kind,
        purged_at_unix_millis: overrides
            .purged_at_unix_millis
            .unwrap_or(DEFAULT_PURGED_AT_UNIX_MILLIS),
        purged_record_count: overrides.purged_record_count.unwrap_or(1_u16),
        erased_encrypted_slot_count: overrides.erased_encrypted_slot_count.unwrap_or(0_u32),
        has_more_expired: overrides.has_more_expired.unwrap_or(false),
    }
}
