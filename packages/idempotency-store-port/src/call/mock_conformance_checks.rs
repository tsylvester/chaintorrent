//! Emitted output-form conformance verification helper shared by producer and consumer contract runners in [`super`].

use boundary_wrappers::idempotency_primitives::{SettlementOutcomeKind, StageIdempotencyKey};

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, OutcomeOutputSlotDeclaration,
    SagaRunLifecycleState, SingleUseCustodySlot, SingleUseCustodySlotForm,
};
use crate::port::{
    CustodyCommitConfirmation, IdempotencyStoreOutput, LapsedRecordEntry, SettledOutputSlotStatus,
    SettledStageReplay, StageLeaseAcquisitionDecision, StageResumeDecision,
};

use super::interface::{IdempotencyStoreContractViolation, IdempotencyStoreOutputConformanceCheck};
use super::interface_contract::InternalContractCheckReturn;

fn check_ascending_confirmations(
    confirmations: &[CustodyCommitConfirmation],
    expected_forms: &[SingleUseCustodySlotForm],
) -> bool {
    if confirmations.len() != expected_forms.len() {
        return false;
    }
    for pair in confirmations.windows(2) {
        if let [prev, curr] = pair
            && curr.slot_index <= prev.slot_index
        {
            return false;
        }
    }
    confirmations
        .iter()
        .zip(expected_forms.iter())
        .all(|(conf, expected)| {
            conf.slot_form == *expected
                && conf.encrypted_at_rest == expected.requires_at_rest_encryption()
        })
}

fn check_settled_replay(
    replay: &SettledStageReplay,
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
) -> bool {
    if !replay.outcome_record.matches_form(expected_outcome_form) {
        return false;
    }
    let decls = replay.outcome_record.output_slot_declarations();
    if replay.output_slot_statuses.len() != decls.len() {
        return false;
    }
    for pair in replay.output_slot_statuses.windows(2) {
        if let [prev, curr] = pair
            && curr.declaration.slot_index() <= prev.declaration.slot_index()
        {
            return false;
        }
    }
    replay
        .output_slot_statuses
        .iter()
        .zip(decls.iter())
        .all(|(entry, decl)| {
            entry.declaration == *decl
                && match (decl.custody_mode().is_single_use(), entry.status) {
                    (false, SettledOutputSlotStatus::MultiUseAvailable)
                    | (
                        true,
                        SettledOutputSlotStatus::SingleUseUnclaimed
                        | SettledOutputSlotStatus::SingleUseAlreadyClaimed,
                    ) => true,
                    (
                        false,
                        SettledOutputSlotStatus::SingleUseUnclaimed
                        | SettledOutputSlotStatus::SingleUseAlreadyClaimed,
                    )
                    | (true, SettledOutputSlotStatus::MultiUseAvailable) => false,
                }
        })
}

fn check_resumed_custody_slots(
    in_flight_custody_slots: &[SingleUseCustodySlot],
    custodied_input_slots: &[SingleUseCustodySlotForm],
) -> bool {
    if in_flight_custody_slots.len() != custodied_input_slots.len() {
        return false;
    }
    for pair in in_flight_custody_slots.windows(2) {
        if let [prev, curr] = pair
            && curr.slot_index() <= prev.slot_index()
        {
            return false;
        }
    }
    in_flight_custody_slots
        .iter()
        .zip(custodied_input_slots.iter())
        .all(|(slot, expected)| slot.slot_form() == *expected)
}

const fn entry_key(entry: &LapsedRecordEntry) -> StageIdempotencyKey {
    match entry {
        LapsedRecordEntry::StageLease(stage) => stage.stage_key,
        LapsedRecordEntry::SagaRun(saga) => saga.progress_record.run_key(),
    }
}

const fn conformance_err(
    operation_kind: IdempotencyStoreOperationKind,
    check: IdempotencyStoreOutputConformanceCheck,
) -> IdempotencyStoreContractViolation {
    IdempotencyStoreContractViolation::EmittedOutputConformance {
        operation_kind,
        check,
    }
}

pub(super) fn verify_emitted_output_conformance(
    expected_output_form: &IdempotencyStoreOutputForm,
    output: &IdempotencyStoreOutput,
) -> InternalContractCheckReturn {
    let operation_kind = expected_output_form.operation_kind();
    let (actual_op, actual_form) = match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(r) => (
            IdempotencyStoreOperationKind::AcquireStageLease,
            &r.output_form,
        ),
        IdempotencyStoreOutput::StageResumedOrReplay(r) => (
            IdempotencyStoreOperationKind::ResumeStageByKey,
            &r.output_form,
        ),
        IdempotencyStoreOutput::StageLeaseRenewed(r) => (
            IdempotencyStoreOperationKind::RenewStageLease,
            &r.output_form,
        ),
        IdempotencyStoreOutput::StageOutcomeSettled(r) => (
            IdempotencyStoreOperationKind::SettleStageOutcome,
            &r.output_form,
        ),
        IdempotencyStoreOutput::SingleUseOutputsClaimed(r) => (
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            &r.output_form,
        ),
        IdempotencyStoreOutput::SagaRunCheckpointed(r) => (
            IdempotencyStoreOperationKind::CheckpointSagaRun,
            &r.output_form,
        ),
        IdempotencyStoreOutput::LapsedRecordsListed(r) => (
            IdempotencyStoreOperationKind::ListLapsedRecords,
            &r.output_form,
        ),
        IdempotencyStoreOutput::ExpiredRecordsPurged(r) => (
            IdempotencyStoreOperationKind::PurgeExpiredRecords,
            &r.output_form,
        ),
    };
    if actual_op != operation_kind {
        return Err(conformance_err(
            operation_kind,
            IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
        ));
    }
    if actual_form != expected_output_form {
        return Err(conformance_err(
            operation_kind,
            IdempotencyStoreOutputConformanceCheck::OutputFormMatchesAccepted,
        ));
    }

    match expected_output_form {
        IdempotencyStoreOutputForm::StageLeaseOrReplay {
            scope_kind,
            custody_slots,
            expected_outcome_form,
            ..
        } => {
            let IdempotencyStoreOutput::StageLeaseOrReplay(resp) = output else {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
                ));
            };
            match &resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                    let token_ok = grant
                        .previous_lapsed_token
                        .is_none_or(|prev| prev < grant.active_fencing_token);
                    if grant.stage_key.scope_kind() != *scope_kind
                        || grant.granted_at_unix_millis < grant.stage_key.issued_at_unix_millis()
                        || grant.lease_expires_at_unix_millis <= grant.granted_at_unix_millis
                        || !token_ok
                    {
                        return Err(conformance_err(
                            operation_kind,
                            IdempotencyStoreOutputConformanceCheck::StageKeyAndFencingTokenConsistent,
                        ));
                    }
                    if !check_ascending_confirmations(&grant.custody_confirmations, custody_slots) {
                        return Err(conformance_err(
                            operation_kind,
                            IdempotencyStoreOutputConformanceCheck::AscendingSlotConfirmationsAndStatuses,
                        ));
                    }
                }
                StageLeaseAcquisitionDecision::SettledReplay(replay) => {
                    if !check_settled_replay(replay, expected_outcome_form) {
                        return Err(conformance_err(
                            operation_kind,
                            IdempotencyStoreOutputConformanceCheck::AscendingSlotConfirmationsAndStatuses,
                        ));
                    }
                }
            }
        }
        IdempotencyStoreOutputForm::StageResumedOrReplay {
            scope_kind,
            custodied_input_slots,
            expected_outcome_form,
            ..
        } => {
            let IdempotencyStoreOutput::StageResumedOrReplay(resp) = output else {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
                ));
            };
            match &resp.decision {
                StageResumeDecision::ReclaimedInFlight(resumed) => {
                    if resumed.stage_key.scope_kind() != *scope_kind
                        || resumed.previous_lapsed_token >= resumed.active_fencing_token
                        || resumed.granted_at_unix_millis
                            < resumed.stage_key.issued_at_unix_millis()
                        || resumed.lease_expires_at_unix_millis <= resumed.granted_at_unix_millis
                    {
                        return Err(conformance_err(
                            operation_kind,
                            IdempotencyStoreOutputConformanceCheck::StageKeyAndFencingTokenConsistent,
                        ));
                    }
                    if !check_resumed_custody_slots(
                        &resumed.in_flight_custody_slots,
                        custodied_input_slots,
                    ) {
                        return Err(conformance_err(
                            operation_kind,
                            IdempotencyStoreOutputConformanceCheck::AscendingSlotConfirmationsAndStatuses,
                        ));
                    }
                }
                StageResumeDecision::SettledReplay(replay) => {
                    if !check_settled_replay(replay, expected_outcome_form) {
                        return Err(conformance_err(
                            operation_kind,
                            IdempotencyStoreOutputConformanceCheck::AscendingSlotConfirmationsAndStatuses,
                        ));
                    }
                }
            }
        }
        IdempotencyStoreOutputForm::StageLeaseRenewed { scope_kind, .. } => {
            let IdempotencyStoreOutput::StageLeaseRenewed(resp) = output else {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
                ));
            };
            if resp.stage_key.scope_kind() != *scope_kind
                || resp.renewed_at_unix_millis < resp.stage_key.issued_at_unix_millis()
                || resp.lease_expires_at_unix_millis <= resp.renewed_at_unix_millis
            {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::StageKeyAndFencingTokenConsistent,
                ));
            }
        }
        IdempotencyStoreOutputForm::StageOutcomeSettled {
            scope_kind,
            outcome_form,
            ..
        } => {
            let IdempotencyStoreOutput::StageOutcomeSettled(resp) = output else {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
                ));
            };
            let fact_matches_kind = match resp.outcome_kind {
                SettlementOutcomeKind::OutputProducts => resp.observed_fact_kind.is_none(),
                SettlementOutcomeKind::ObservedServiceSettlement => {
                    resp.observed_fact_kind.is_some()
                }
            };
            if resp.stage_key.scope_kind() != *scope_kind
                || resp.settled_at_unix_millis < resp.stage_key.issued_at_unix_millis()
                || resp.retention_expires_at_unix_millis < resp.settled_at_unix_millis
                || !fact_matches_kind
            {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::StageKeyAndFencingTokenConsistent,
                ));
            }
            let expected_output_custody: Vec<SingleUseCustodySlotForm> =
                match outcome_form.arm_form() {
                    IdempotencyOutcomeArmForm::OutputProducts { output_slots } => output_slots
                        .iter()
                        .filter_map(OutcomeOutputSlotDeclaration::single_use_custody_form)
                        .collect(),
                    IdempotencyOutcomeArmForm::ObservedSettlement { .. } => Vec::new(),
                };
            if !check_ascending_confirmations(
                &resp.output_custody_confirmations,
                &expected_output_custody,
            ) {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::AscendingSlotConfirmationsAndStatuses,
                ));
            }
        }
        IdempotencyStoreOutputForm::SingleUseOutputsClaimed {
            scope_kind,
            claimed_output_slots,
            ..
        } => {
            let IdempotencyStoreOutput::SingleUseOutputsClaimed(resp) = output else {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
                ));
            };
            if resp.stage_key.scope_kind() != *scope_kind
                || resp.claimed_at_unix_millis < resp.stage_key.issued_at_unix_millis()
            {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::StageKeyAndFencingTokenConsistent,
                ));
            }
            if resp.claimed_outputs.total_slot_count() != claimed_output_slots.len() {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::AscendingSlotConfirmationsAndStatuses,
                ));
            }
        }
        IdempotencyStoreOutputForm::SagaRunCheckpointed {
            namespace,
            scope_kind,
            record_version,
            compensable_stage_count,
        } => {
            let IdempotencyStoreOutput::SagaRunCheckpointed(resp) = output else {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
                ));
            };
            let token_ok = resp
                .previous_lapsed_token
                .is_none_or(|prev| prev < resp.active_fencing_token);
            if resp.progress_record.fencing_token() != resp.active_fencing_token || !token_ok {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::StageKeyAndFencingTokenConsistent,
                ));
            }
            let is_terminal = match resp.progress_record.lifecycle_state() {
                SagaRunLifecycleState::Completed | SagaRunLifecycleState::CompensatedAborted => {
                    true
                }
                SagaRunLifecycleState::ExecutingForward
                | SagaRunLifecycleState::CompensatingReverse
                | SagaRunLifecycleState::Finalizing
                | SagaRunLifecycleState::EscalatedUnresolvable => false,
            };
            let deadlines_ok = if is_terminal {
                resp.lease_expires_at_unix_millis.is_none()
                    && resp.retention_expires_at_unix_millis.is_some()
            } else {
                resp.lease_expires_at_unix_millis.is_some()
                    && resp.retention_expires_at_unix_millis.is_none()
            };
            if resp.progress_record.namespace() != namespace
                || resp.progress_record.run_key().scope_kind() != *scope_kind
                || resp.progress_record.record_version() != *record_version
                || resp.progress_record.compensable_stages().len()
                    != usize::from(*compensable_stage_count)
                || !deadlines_ok
            {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::SagaCheckpointProgressConsistent,
                ));
            }
        }
        IdempotencyStoreOutputForm::LapsedRecordsListed {
            table_kind,
            max_records,
            ..
        } => {
            let IdempotencyStoreOutput::LapsedRecordsListed(resp) = output else {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
                ));
            };
            let table_entries_ok = resp.entries.iter().all(|entry| match (table_kind, entry) {
                (
                    IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    LapsedRecordEntry::StageLease(_),
                )
                | (IdempotencyRecordTableKind::SagaRuns, LapsedRecordEntry::SagaRun(_)) => true,
                (
                    IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    LapsedRecordEntry::SagaRun(_),
                )
                | (IdempotencyRecordTableKind::SagaRuns, LapsedRecordEntry::StageLease(_)) => false,
            });
            let mut ascending_keys = true;
            for pair in resp.entries.windows(2) {
                if let [prev, curr] = pair
                    && entry_key(curr) <= entry_key(prev)
                {
                    ascending_keys = false;
                }
            }
            let cursor_ok = match resp.next_cursor {
                None => true,
                Some(cursor) => resp
                    .entries
                    .last()
                    .is_some_and(|last| entry_key(last) == cursor),
            };
            if resp.table_kind != *table_kind
                || resp.entries.len() > usize::from(*max_records)
                || !table_entries_ok
                || !ascending_keys
                || !cursor_ok
            {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::ScanOrderingCursorAndBatchBounds,
                ));
            }
        }
        IdempotencyStoreOutputForm::ExpiredRecordsPurged {
            table_kind,
            max_records,
            ..
        } => {
            let IdempotencyStoreOutput::ExpiredRecordsPurged(resp) = output else {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
                ));
            };
            if resp.table_kind != *table_kind || resp.purged_record_count > *max_records {
                return Err(conformance_err(
                    operation_kind,
                    IdempotencyStoreOutputConformanceCheck::PurgeCountsWithinBatchCeiling,
                ));
            }
        }
    }
    Ok(())
}
