//! Direct workspace `tracing` span/event instrumentation, saturating duration calculation, and exhaustive composition-refusal slot mapping for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;

use crate::acceptance::{IdempotencyStoreCompositionRefusal, IdempotencyStoreOperationSlotForms};
use crate::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, IdempotencyStorePlanParams, InputFingerprintSlotForm,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStoreRefusalKind, IdempotencyStoreSlotKind,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, LeaseLapsedContext, OperationScopedReceiptSlot,
};
use crate::port::{IdempotencyStoreOutput, StageLeaseAcquisitionDecision, StageResumeDecision};

const fn to_stage_operation_kind(
    operation_kind: IdempotencyStoreOperationKind,
) -> Option<IdempotencyStoreStageOperationKind> {
    match operation_kind {
        IdempotencyStoreOperationKind::AcquireStageLease => {
            Some(IdempotencyStoreStageOperationKind::AcquireStageLease)
        }
        IdempotencyStoreOperationKind::ResumeStageByKey => {
            Some(IdempotencyStoreStageOperationKind::ResumeStageByKey)
        }
        IdempotencyStoreOperationKind::RenewStageLease => {
            Some(IdempotencyStoreStageOperationKind::RenewStageLease)
        }
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            Some(IdempotencyStoreStageOperationKind::SettleStageOutcome)
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            Some(IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs)
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun
        | IdempotencyStoreOperationKind::ListLapsedRecords
        | IdempotencyStoreOperationKind::PurgeExpiredRecords => None,
    }
}

const fn stage_slot_or_input_form(
    operation_kind: IdempotencyStoreOperationKind,
    stage_slot: IdempotencyStoreStageSlotKind,
) -> OperationScopedReceiptSlot {
    match to_stage_operation_kind(operation_kind) {
        Some(stage_operation) => OperationScopedReceiptSlot::StageTable {
            stage_operation,
            rejected_slot: stage_slot,
        },
        None => OperationScopedReceiptSlot::Universal {
            operation_kind,
            rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
        },
    }
}

pub(super) fn map_composition_refusal_to_scoped_slot(
    operation_kind: IdempotencyStoreOperationKind,
    operation_slots: &IdempotencyStoreOperationSlotForms,
    refusal: &IdempotencyStoreCompositionRefusal,
) -> OperationScopedReceiptSlot {
    match refusal {
        IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
            }
        }
        IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder { .. }
        | IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch { .. }
        | IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
            }
        }
        IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds { .. }
        | IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
            }
        }
        IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
            }
        }
        IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds { .. } => {
            stage_slot_or_input_form(
                operation_kind,
                IdempotencyStoreStageSlotKind::InputFingerprintRecord,
            )
        }
        IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds {
            slot_index,
            single_use_form,
            ..
        } => {
            let from_fingerprint = match operation_slots {
                IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    fingerprint_slots, ..
                } => matches!(
                    fingerprint_slots.get(*slot_index),
                    Some(InputFingerprintSlotForm::SingleUseWrapperDigest {
                        single_use_form: fp_form,
                    }) if fp_form == single_use_form
                ),
                IdempotencyStoreOperationSlotForms::ResumeStageByKey { .. }
                | IdempotencyStoreOperationSlotForms::RenewStageLease { .. }
                | IdempotencyStoreOperationSlotForms::SettleStageOutcome { .. }
                | IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs { .. }
                | IdempotencyStoreOperationSlotForms::CheckpointSagaRun { .. }
                | IdempotencyStoreOperationSlotForms::ListLapsedRecords { .. }
                | IdempotencyStoreOperationSlotForms::PurgeExpiredRecords { .. } => false,
            };
            if from_fingerprint {
                stage_slot_or_input_form(
                    operation_kind,
                    IdempotencyStoreStageSlotKind::InputFingerprintRecord,
                )
            } else {
                stage_slot_or_input_form(
                    operation_kind,
                    IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                )
            }
        }
        IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden { .. }
        | IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch { .. } => {
            stage_slot_or_input_form(
                operation_kind,
                IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
            )
        }
        IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
            ..
        }
        | IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient { .. } => {
            stage_slot_or_input_form(
                operation_kind,
                IdempotencyStoreStageSlotKind::ServiceDeduplicationSlot,
            )
        }
        IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed { .. } => {
            stage_slot_or_input_form(
                operation_kind,
                IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
            )
        }
        IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling { .. } => {
            if operation_kind == IdempotencyStoreOperationKind::CheckpointSagaRun {
                OperationScopedReceiptSlot::SagaProgressCheckpoint
            } else {
                OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                }
            }
        }
    }
}

pub(super) fn output_duration_millis(
    output: &IdempotencyStoreOutput,
    call_started_at_unix_millis: u64,
) -> u64 {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match &resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant
                .granted_at_unix_millis
                .saturating_sub(call_started_at_unix_millis),
            StageLeaseAcquisitionDecision::SettledReplay(_) => 0_u64,
        },
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => match &resp.decision {
            StageResumeDecision::ReclaimedInFlight(resumed) => resumed
                .granted_at_unix_millis
                .saturating_sub(call_started_at_unix_millis),
            StageResumeDecision::SettledReplay(_) => 0_u64,
        },
        IdempotencyStoreOutput::StageLeaseRenewed(resp) => resp
            .renewed_at_unix_millis
            .saturating_sub(call_started_at_unix_millis),
        IdempotencyStoreOutput::StageOutcomeSettled(resp) => resp
            .settled_at_unix_millis
            .saturating_sub(call_started_at_unix_millis),
        IdempotencyStoreOutput::SingleUseOutputsClaimed(resp) => resp
            .claimed_at_unix_millis
            .saturating_sub(call_started_at_unix_millis),
        IdempotencyStoreOutput::SagaRunCheckpointed(resp) => resp
            .progress_record
            .updated_at_unix_millis()
            .saturating_sub(call_started_at_unix_millis),
        IdempotencyStoreOutput::LapsedRecordsListed(resp) => resp
            .observed_at_unix_millis
            .saturating_sub(call_started_at_unix_millis),
        IdempotencyStoreOutput::ExpiredRecordsPurged(resp) => resp
            .purged_at_unix_millis
            .saturating_sub(call_started_at_unix_millis),
    }
}

pub(super) fn emit_acceptance_refusal_setting_event(refusal: &IdempotencyStoreCompositionRefusal) {
    match refusal {
        IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds {
            bounds,
            requested_millis,
            ..
        } => {
            tracing::warn!(
                setting = "timing_policy.lease_duration_millis",
                requested_millis = *requested_millis,
                min_millis = bounds.min_millis(),
                max_millis = bounds.max_millis(),
                "idempotency_store_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds {
            bounds,
            requested_millis,
            ..
        } => {
            tracing::warn!(
                setting = "timing_policy.retention_duration_millis",
                requested_millis = *requested_millis,
                min_millis = bounds.min_millis(),
                max_millis = bounds.max_millis(),
                "idempotency_store_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds {
            actual_records,
            max_records,
        } => {
            tracing::warn!(
                setting = "declaration.max_scan_batch_records",
                actual_records = *actual_records,
                max_records = *max_records,
                "idempotency_store_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds {
            actual_count,
            max_count,
        } => {
            tracing::warn!(
                setting = "declaration.max_fingerprint_slots",
                actual_count = *actual_count,
                max_count = *max_count,
                "idempotency_store_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds {
            min_count,
            max_count,
            actual_count,
        } => {
            tracing::warn!(
                setting = "declaration.max_single_use_custody_slots",
                min_count = *min_count,
                max_count = *max_count,
                actual_count = *actual_count,
                "idempotency_store_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling {
            actual_stages,
            max_stages,
        } => {
            tracing::warn!(
                setting = "declaration.max_saga_compensable_stages",
                actual_stages = *actual_stages,
                max_stages = *max_stages,
                "idempotency_store_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder { .. }
        | IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder { .. }
        | IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch { .. }
        | IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder { .. }
        | IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable { .. }
        | IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden { .. }
        | IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
            ..
        }
        | IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient { .. }
        | IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed { .. } => {}
    }
}

pub(super) fn emit_lapsed_lease_setting_event(
    plan_params: &IdempotencyStorePlanParams,
    lapsed: &LeaseLapsedContext,
) {
    tracing::warn!(
        setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = plan_params.timing_policy().lease_duration_millis(),
        lease_expires_at_unix_millis = lapsed.lease_expires_at_unix_millis(),
        observed_at_unix_millis = lapsed.observed_at_unix_millis(),
        "idempotency_store_lease_lapsed"
    );
}

pub(super) fn emit_conformant_setting_events(
    declaration: &IdempotencyStoreDeclaration,
    plan_params: &IdempotencyStorePlanParams,
    operation_slots: &IdempotencyStoreOperationSlotForms,
    output: &IdempotencyStoreOutput,
) {
    let timing = plan_params.timing_policy();
    match operation_slots {
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            fingerprint_slots,
            custody_slots,
            ..
        } => {
            if fingerprint_slots.len() >= declaration.max_fingerprint_slots() {
                tracing::info!(
                    setting = "declaration.max_fingerprint_slots",
                    max_fingerprint_slots = declaration.max_fingerprint_slots(),
                    "idempotency_store_setting_bound_reached"
                );
            }
            if custody_slots.len() >= declaration.max_single_use_custody_slots() {
                tracing::info!(
                    setting = "declaration.max_single_use_custody_slots",
                    max_single_use_custody_slots = declaration.max_single_use_custody_slots(),
                    "idempotency_store_setting_bound_reached"
                );
            }
        }
        IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
            claimed_output_slots,
            ..
        } => {
            if claimed_output_slots.len() >= declaration.max_single_use_custody_slots() {
                tracing::info!(
                    setting = "declaration.max_single_use_custody_slots",
                    max_single_use_custody_slots = declaration.max_single_use_custody_slots(),
                    "idempotency_store_setting_bound_reached"
                );
            }
        }
        IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
            compensable_stage_count,
            ..
        } => {
            if *compensable_stage_count >= declaration.max_saga_compensable_stages() {
                tracing::info!(
                    setting = "declaration.max_saga_compensable_stages",
                    max_saga_compensable_stages = declaration.max_saga_compensable_stages(),
                    "idempotency_store_setting_bound_reached"
                );
            }
        }
        IdempotencyStoreOperationSlotForms::ResumeStageByKey { .. }
        | IdempotencyStoreOperationSlotForms::RenewStageLease { .. }
        | IdempotencyStoreOperationSlotForms::SettleStageOutcome { .. }
        | IdempotencyStoreOperationSlotForms::ListLapsedRecords { .. }
        | IdempotencyStoreOperationSlotForms::PurgeExpiredRecords { .. } => {}
    }

    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => {
            if let StageLeaseAcquisitionDecision::LeaseGranted(grant) = &resp.decision
                && grant.previous_lapsed_token.is_some()
            {
                tracing::info!(
                    setting = "timing_policy.lease_duration_millis",
                    lease_duration_millis = timing.lease_duration_millis(),
                    "idempotency_store_lapsed_lease_reclaimed"
                );
            }
        }
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => {
            if let StageResumeDecision::ReclaimedInFlight(_) = &resp.decision {
                tracing::info!(
                    setting = "timing_policy.lease_duration_millis",
                    lease_duration_millis = timing.lease_duration_millis(),
                    "idempotency_store_lapsed_lease_reclaimed"
                );
            }
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(resp) => {
            if resp.previous_lapsed_token.is_some() {
                tracing::info!(
                    setting = "timing_policy.lease_duration_millis",
                    lease_duration_millis = timing.lease_duration_millis(),
                    "idempotency_store_lapsed_lease_reclaimed"
                );
            }
        }
        IdempotencyStoreOutput::LapsedRecordsListed(resp) => {
            if !resp.entries.is_empty() {
                tracing::info!(
                    setting = "timing_policy.lease_duration_millis",
                    lease_duration_millis = timing.lease_duration_millis(),
                    listed_count = resp.entries.len(),
                    "idempotency_store_lapsed_records_observed"
                );
            }
            if resp.next_cursor.is_some()
                || resp.entries.len() >= usize::from(declaration.max_scan_batch_records())
            {
                tracing::info!(
                    setting = "declaration.max_scan_batch_records",
                    max_scan_batch_records = declaration.max_scan_batch_records(),
                    returned_records = resp.entries.len(),
                    "idempotency_store_scan_batch_ceiling_reached"
                );
            }
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(resp) => {
            if resp.purged_record_count > 0 || resp.erased_encrypted_slot_count > 0 {
                tracing::info!(
                    setting = "timing_policy.retention_duration_millis",
                    retention_duration_millis = timing.retention_duration_millis(),
                    purged_record_count = resp.purged_record_count,
                    erased_encrypted_slot_count = resp.erased_encrypted_slot_count,
                    "idempotency_store_retention_eviction_observed"
                );
            }
            if resp.has_more_expired
                || resp.purged_record_count >= declaration.max_scan_batch_records()
            {
                tracing::info!(
                    setting = "declaration.max_scan_batch_records",
                    max_scan_batch_records = declaration.max_scan_batch_records(),
                    purged_record_count = resp.purged_record_count,
                    "idempotency_store_scan_batch_ceiling_reached"
                );
            }
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {}
    }
}

pub(super) fn emit_success_outcome_event(
    output_form: &IdempotencyStoreOutputForm,
    duration_millis: u64,
) {
    tracing::info!(
        duration_millis = duration_millis,
        emitted_operation_kind = output_form.operation_kind().name(),
        emitted_namespace = output_form.namespace().as_str(),
        "idempotency_store_call_succeeded"
    );
}

pub(super) fn emit_error_outcome_event(error: &IdempotencyStoreError, duration_millis: u64) {
    let summary = error.instrumentation_summary();
    tracing::warn!(
        duration_millis = duration_millis,
        disposition = summary.disposition.name(),
        operation_kind = summary.operation_kind.name(),
        member_identifier = summary.member_identifier.map(IdempotencyStoreIdentifier::name),
        cause_kind = summary.cause_kind.name(),
        refusal_kind = summary.refusal_kind.map(IdempotencyStoreRefusalKind::name),
        rejected_slot = summary.rejected_slot.map(IdempotencyStoreSlotKind::name),
        replayed_fact_kind = summary
            .replayed_fact_kind
            .map(ObservedSettlementFactKind::name),
        deduplication_conflict = ?summary.deduplication_conflict,
        unconsumed_slot_count = summary.unconsumed_slots.len(),
        unconsumed_slots = ?summary.unconsumed_slots,
        "idempotency_store_call_failed"
    );
}
