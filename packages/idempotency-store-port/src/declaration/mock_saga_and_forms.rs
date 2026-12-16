//! Reusable `test-support` builders for saga-progress, operation-form, plan-parameter, and member-declaration types in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ChildIdempotencyKeyParams, FencingToken, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};

use super::interface::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    IdempotencyStorePlanParams, IdempotencyStorePlanParamsConstructorParams,
    InputFingerprintSlotForm, LeaseDurationBounds, MAX_INPUT_FINGERPRINT_SLOTS,
    MAX_SAGA_STAGE_PROGRESS_ENTRIES, MAX_SCAN_BATCH_RECORDS, MAX_SINGLE_USE_CUSTODY_SLOTS,
    RetentionAndLeasePolicy, RetentionBounds, SagaEscalationState, SagaRunLifecycleState,
    SagaRunProgressRecord, SagaRunProgressRecordConstructorParams, SagaStageProgressEntry,
    SagaStageProgressEntryConstructorParams, SagaStageProgressState,
};
use super::mock::{
    build_idempotency_namespace, build_lease_duration_bounds, build_retention_and_lease_policy,
    build_retention_bounds, default_custody_slot_form,
};
use super::mock_records::build_idempotency_outcome_record_form;

/// Optional field overrides for [`build_saga_stage_progress_entry_constructor_params`] and [`build_saga_stage_progress_entry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SagaStageProgressEntryConstructorParamsOverrides {
    /// Optional replacement `topological_index`.
    pub topological_index: Option<u16>,
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional explicit `Option<StageIdempotencyKey>` compensation key (`None` aligns with `progress_state`).
    pub compensation_key: Option<Option<StageIdempotencyKey>>,
    /// Optional explicit `Option<StageIdempotencyKey>` finalizer key (`None` aligns with `progress_state`).
    pub finalizer_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement [`SagaStageProgressState`].
    pub progress_state: Option<SagaStageProgressState>,
}

/// Alias for [`SagaStageProgressEntryConstructorParamsOverrides`].
pub type SagaStageProgressEntryOverrides = SagaStageProgressEntryConstructorParamsOverrides;

/// Builds a valid [`SagaStageProgressEntryConstructorParams`].
#[must_use]
pub fn build_saga_stage_progress_entry_constructor_params(
    overrides: SagaStageProgressEntryConstructorParamsOverrides,
) -> SagaStageProgressEntryConstructorParams {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            ..Default::default()
        })
    });
    let progress_state = overrides
        .progress_state
        .unwrap_or(SagaStageProgressState::ProvisionallyCommitted);
    let child_issued_at = stage_key.issued_at_unix_millis().saturating_add(100);
    let compensation_key = overrides
        .compensation_key
        .unwrap_or_else(|| match progress_state {
            SagaStageProgressState::CompensationInFlight
            | SagaStageProgressState::Compensated
            | SagaStageProgressState::CompensationUnresolvable => Some(
                stage_key
                    .derive_child(ChildIdempotencyKeyParams {
                        child_scope_kind: IdempotencyScopeKind::SagaCompensation,
                        child_identity_label: b"default-saga-compensation",
                        issued_at_unix_millis: child_issued_at,
                    })
                    .expect("valid stage key derives SagaCompensation child key"),
            ),
            SagaStageProgressState::ProvisionallyCommitted
            | SagaStageProgressState::FinalizerInFlight
            | SagaStageProgressState::Finalized => None,
        });
    let finalizer_key = overrides
        .finalizer_key
        .unwrap_or_else(|| match progress_state {
            SagaStageProgressState::FinalizerInFlight | SagaStageProgressState::Finalized => Some(
                stage_key
                    .derive_child(ChildIdempotencyKeyParams {
                        child_scope_kind: IdempotencyScopeKind::SagaFinalizer,
                        child_identity_label: b"default-saga-finalizer",
                        issued_at_unix_millis: child_issued_at,
                    })
                    .expect("valid stage key derives SagaFinalizer child key"),
            ),
            SagaStageProgressState::ProvisionallyCommitted
            | SagaStageProgressState::CompensationInFlight
            | SagaStageProgressState::Compensated
            | SagaStageProgressState::CompensationUnresolvable => None,
        });
    SagaStageProgressEntryConstructorParams {
        topological_index: overrides.topological_index.unwrap_or(0_u16),
        stage_key,
        compensation_key,
        finalizer_key,
        progress_state,
    }
}

/// Builds a valid [`SagaStageProgressEntry`] via [`SagaStageProgressEntry::try_new`].
#[must_use]
pub fn build_saga_stage_progress_entry(
    overrides: SagaStageProgressEntryOverrides,
) -> SagaStageProgressEntry {
    SagaStageProgressEntry::try_new(build_saga_stage_progress_entry_constructor_params(
        overrides,
    ))
    .expect(
        "built SagaStageProgressEntryConstructorParams satisfy child scope and correlation rules",
    )
}

/// Optional field overrides for [`build_saga_run_progress_record_constructor_params`] and [`build_saga_run_progress_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaRunProgressRecordConstructorParamsOverrides {
    /// Optional replacement `record_version`.
    pub record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement `SagaRun` [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `updated_at_unix_millis`.
    pub updated_at_unix_millis: Option<u64>,
    /// Optional replacement [`SagaRunLifecycleState`].
    pub lifecycle_state: Option<SagaRunLifecycleState>,
    /// Optional replacement [`SagaEscalationState`].
    pub escalation_state: Option<SagaEscalationState>,
    /// Optional replacement `Vec<SagaStageProgressEntry>`.
    pub compensable_stages: Option<Vec<SagaStageProgressEntry>>,
}

/// Alias for [`SagaRunProgressRecordConstructorParamsOverrides`].
pub type SagaRunProgressRecordOverrides = SagaRunProgressRecordConstructorParamsOverrides;

/// Builds a valid [`SagaRunProgressRecordConstructorParams`].
#[must_use]
pub fn build_saga_run_progress_record_constructor_params(
    overrides: SagaRunProgressRecordConstructorParamsOverrides,
) -> SagaRunProgressRecordConstructorParams {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            correlation_id: Some([0x11_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: None,
        })
    });
    let lifecycle_state = overrides
        .lifecycle_state
        .unwrap_or(SagaRunLifecycleState::ExecutingForward);
    let compensable_stages = overrides.compensable_stages.unwrap_or_else(|| {
        let stage_key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                correlation_id: Some(*run_key.correlation_id()),
                stage_identity_digest: Some([0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(run_key.issued_at_unix_millis()),
            });
        vec![build_saga_stage_progress_entry(
            SagaStageProgressEntryOverrides {
                topological_index: Some(0_u16),
                stage_key: Some(stage_key),
                ..Default::default()
            },
        )]
    });
    let requires_escalation = lifecycle_state == SagaRunLifecycleState::EscalatedUnresolvable
        || compensable_stages.iter().any(|entry| {
            entry.progress_state() == SagaStageProgressState::CompensationUnresolvable
        });
    let escalation_state = overrides
        .escalation_state
        .unwrap_or(if requires_escalation {
            SagaEscalationState::PendingOperatorAlert
        } else {
            SagaEscalationState::Clear
        });
    let updated_at_unix_millis = overrides
        .updated_at_unix_millis
        .unwrap_or_else(|| run_key.issued_at_unix_millis().saturating_add(500));
    SagaRunProgressRecordConstructorParams {
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        run_key,
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        updated_at_unix_millis,
        lifecycle_state,
        escalation_state,
        compensable_stages,
    }
}

/// Builds a valid [`SagaRunProgressRecord`] via [`SagaRunProgressRecord::try_new`].
#[must_use]
pub fn build_saga_run_progress_record(
    overrides: SagaRunProgressRecordOverrides,
) -> SagaRunProgressRecord {
    SagaRunProgressRecord::try_new(build_saga_run_progress_record_constructor_params(overrides))
        .expect("built SagaRunProgressRecordConstructorParams satisfy saga progress invariants")
}

/// Optional field overrides for [`build_idempotency_store_input_form`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreInputFormOverrides {
    /// Optional target [`IdempotencyStoreOperationKind`] selecting a matching default input form variant.
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional target [`IdempotencyRecordTableKind`] for table-parameterized operations.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional explicit [`IdempotencyStoreInputForm`].
    pub form: Option<IdempotencyStoreInputForm>,
}

/// Builds a valid [`IdempotencyStoreInputForm`].
#[must_use]
pub fn build_idempotency_store_input_form(
    overrides: IdempotencyStoreInputFormOverrides,
) -> IdempotencyStoreInputForm {
    if let Some(explicit) = overrides.form {
        return explicit;
    }
    let op = overrides
        .operation_kind
        .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease);
    let table_kind = overrides
        .table_kind
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    match op {
        IdempotencyStoreOperationKind::AcquireStageLease => {
            IdempotencyStoreInputForm::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
                    declared_max_encoded_bytes: 1_024,
                }],
                custody_slots: Vec::new(),
                deduplication_form: None,
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }
        }
        IdempotencyStoreOperationKind::ResumeStageByKey => {
            IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }
        }
        IdempotencyStoreOperationKind::RenewStageLease => {
            IdempotencyStoreInputForm::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            }
        }
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: build_idempotency_outcome_record_form(Default::default()),
                observed_fact_kind: None,
            }
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            IdempotencyStoreInputForm::ClaimSingleUseOutputs {
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: vec![default_custody_slot_form(true)],
            }
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun => {
            IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 1_u16,
            }
        }
        IdempotencyStoreOperationKind::ListLapsedRecords => {
            IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind,
                max_records: 64_u16,
            }
        }
        IdempotencyStoreOperationKind::PurgeExpiredRecords => {
            IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind,
                max_records: 64_u16,
            }
        }
    }
}

/// Optional field overrides for [`build_idempotency_store_output_form`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreOutputFormOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional target [`IdempotencyStoreOperationKind`] selecting a matching default output form variant.
    pub operation_kind: Option<IdempotencyStoreOperationKind>,
    /// Optional target [`IdempotencyRecordTableKind`] for table-parameterized operations.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional explicit [`IdempotencyStoreOutputForm`].
    pub form: Option<IdempotencyStoreOutputForm>,
}

/// Builds a valid [`IdempotencyStoreOutputForm`].
#[must_use]
pub fn build_idempotency_store_output_form(
    overrides: IdempotencyStoreOutputFormOverrides,
) -> IdempotencyStoreOutputForm {
    if let Some(explicit) = overrides.form {
        return explicit;
    }
    let namespace = overrides
        .namespace
        .unwrap_or_else(|| build_idempotency_namespace(Default::default()));
    let op = overrides
        .operation_kind
        .unwrap_or(IdempotencyStoreOperationKind::AcquireStageLease);
    let table_kind = overrides
        .table_kind
        .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    match op {
        IdempotencyStoreOperationKind::AcquireStageLease => {
            IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace,
                scope_kind: IdempotencyScopeKind::StageExecution,
                custody_slots: Vec::new(),
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }
        }
        IdempotencyStoreOperationKind::ResumeStageByKey => {
            IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace,
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }
        }
        IdempotencyStoreOperationKind::RenewStageLease => {
            IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace,
                scope_kind: IdempotencyScopeKind::StageExecution,
            }
        }
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            IdempotencyStoreOutputForm::StageOutcomeSettled {
                namespace,
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: build_idempotency_outcome_record_form(Default::default()),
            }
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            IdempotencyStoreOutputForm::SingleUseOutputsClaimed {
                namespace,
                scope_kind: IdempotencyScopeKind::StageExecution,
                claimed_output_slots: vec![default_custody_slot_form(true)],
            }
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun => {
            IdempotencyStoreOutputForm::SagaRunCheckpointed {
                namespace,
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 1_u16,
            }
        }
        IdempotencyStoreOperationKind::ListLapsedRecords => {
            IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace,
                table_kind,
                max_records: 64_u16,
            }
        }
        IdempotencyStoreOperationKind::PurgeExpiredRecords => {
            IdempotencyStoreOutputForm::ExpiredRecordsPurged {
                namespace,
                table_kind,
                max_records: 64_u16,
            }
        }
    }
}

/// Optional field overrides for [`build_idempotency_store_plan_params_constructor_params`] and [`build_idempotency_store_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStorePlanParamsConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`].
    pub timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional replacement `BTreeSet<IdempotencyRecordTableKind>`.
    pub admitted_tables: Option<BTreeSet<IdempotencyRecordTableKind>>,
    /// Optional replacement `BTreeSet<IdempotencyStoreOperationKind>`.
    pub admitted_operations: Option<BTreeSet<IdempotencyStoreOperationKind>>,
}

/// Alias for [`IdempotencyStorePlanParamsConstructorParamsOverrides`].
pub type IdempotencyStorePlanParamsOverrides = IdempotencyStorePlanParamsConstructorParamsOverrides;

/// Builds a valid [`IdempotencyStorePlanParamsConstructorParams`].
#[must_use]
pub fn build_idempotency_store_plan_params_constructor_params(
    overrides: IdempotencyStorePlanParamsConstructorParamsOverrides,
) -> IdempotencyStorePlanParamsConstructorParams {
    IdempotencyStorePlanParamsConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        timing_policy: overrides
            .timing_policy
            .unwrap_or_else(|| build_retention_and_lease_policy(Default::default())),
        admitted_tables: overrides
            .admitted_tables
            .unwrap_or_else(|| BTreeSet::from(IdempotencyRecordTableKind::ALL)),
        admitted_operations: overrides
            .admitted_operations
            .unwrap_or_else(|| BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
    }
}

/// Builds a valid [`IdempotencyStorePlanParams`] via [`IdempotencyStorePlanParams::try_new`].
#[must_use]
pub fn build_idempotency_store_plan_params(
    overrides: IdempotencyStorePlanParamsOverrides,
) -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::try_new(build_idempotency_store_plan_params_constructor_params(
        overrides,
    ))
    .expect(
        "built IdempotencyStorePlanParamsConstructorParams carry non-empty table-consistent sets",
    )
}

/// Optional field overrides for [`build_idempotency_store_declaration_constructor_params`] and [`build_idempotency_store_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStoreDeclarationConstructorParamsOverrides {
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `BTreeSet<IdempotencyRecordTableKind>`.
    pub supported_tables: Option<BTreeSet<IdempotencyRecordTableKind>>,
    /// Optional replacement `BTreeSet<IdempotencyStoreOperationKind>`.
    pub supported_operations: Option<BTreeSet<IdempotencyStoreOperationKind>>,
    /// Optional replacement `BTreeSet<SettlementOutcomeRecordVersion>`.
    pub supported_record_versions: Option<BTreeSet<SettlementOutcomeRecordVersion>>,
    /// Optional replacement [`LeaseDurationBounds`].
    pub lease_duration_bounds: Option<LeaseDurationBounds>,
    /// Optional replacement [`RetentionBounds`].
    pub retention_bounds: Option<RetentionBounds>,
    /// Optional replacement `max_fingerprint_slots`.
    pub max_fingerprint_slots: Option<usize>,
    /// Optional replacement `max_single_use_custody_slots`.
    pub max_single_use_custody_slots: Option<usize>,
    /// Optional replacement `max_saga_compensable_stages`.
    pub max_saga_compensable_stages: Option<u16>,
    /// Optional replacement `max_scan_batch_records`.
    pub max_scan_batch_records: Option<u16>,
    /// Optional replacement `enforces_at_rest_secret_encryption`.
    pub enforces_at_rest_secret_encryption: Option<bool>,
    /// Optional replacement `can_raise_post_admission_failure`.
    pub can_raise_post_admission_failure: Option<bool>,
}

/// Alias for [`IdempotencyStoreDeclarationConstructorParamsOverrides`].
pub type IdempotencyStoreDeclarationOverrides =
    IdempotencyStoreDeclarationConstructorParamsOverrides;

/// Builds a valid [`IdempotencyStoreDeclarationConstructorParams`].
#[must_use]
pub fn build_idempotency_store_declaration_constructor_params(
    overrides: IdempotencyStoreDeclarationConstructorParamsOverrides,
) -> IdempotencyStoreDeclarationConstructorParams {
    let max_saga_u16 = u16::try_from(MAX_SAGA_STAGE_PROGRESS_ENTRIES)
        .expect("MAX_SAGA_STAGE_PROGRESS_ENTRIES fits in u16");
    IdempotencyStoreDeclarationConstructorParams {
        identifier: overrides
            .identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        supported_tables: overrides
            .supported_tables
            .unwrap_or_else(|| BTreeSet::from(IdempotencyRecordTableKind::ALL)),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
        supported_record_versions: overrides
            .supported_record_versions
            .unwrap_or_else(|| BTreeSet::from(SettlementOutcomeRecordVersion::ALL)),
        lease_duration_bounds: overrides
            .lease_duration_bounds
            .unwrap_or_else(|| build_lease_duration_bounds(Default::default())),
        retention_bounds: overrides
            .retention_bounds
            .unwrap_or_else(|| build_retention_bounds(Default::default())),
        max_fingerprint_slots: overrides
            .max_fingerprint_slots
            .unwrap_or(MAX_INPUT_FINGERPRINT_SLOTS),
        max_single_use_custody_slots: overrides
            .max_single_use_custody_slots
            .unwrap_or(MAX_SINGLE_USE_CUSTODY_SLOTS),
        max_saga_compensable_stages: overrides
            .max_saga_compensable_stages
            .unwrap_or(max_saga_u16),
        max_scan_batch_records: overrides
            .max_scan_batch_records
            .unwrap_or(MAX_SCAN_BATCH_RECORDS),
        enforces_at_rest_secret_encryption: overrides
            .enforces_at_rest_secret_encryption
            .unwrap_or(true),
        can_raise_post_admission_failure: overrides
            .can_raise_post_admission_failure
            .unwrap_or(true),
    }
}

/// Builds a valid [`IdempotencyStoreDeclaration`] via [`IdempotencyStoreDeclaration::try_new`].
#[must_use]
pub fn build_idempotency_store_declaration(
    overrides: IdempotencyStoreDeclarationOverrides,
) -> IdempotencyStoreDeclaration {
    IdempotencyStoreDeclaration::try_new(build_idempotency_store_declaration_constructor_params(
        overrides,
    ))
    .expect("built IdempotencyStoreDeclarationConstructorParams satisfy member declaration bounds")
}
