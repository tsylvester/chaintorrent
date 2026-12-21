//! Non-secret data-only outcome-witness framing, observed-slot fact framing, store-output operation projection, and direct `tracing` telemetry helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, SettlementOutcomeRecordVersion};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::port::IdempotencyStoreOutput;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId,
};
use crate::port::{
    CredentialStoreSlotObservation, CredentialStoreSlotPresence, CredentialStoreSlotReceipt,
};

use super::interface::{
    CredentialStoreReconcileError, CredentialStoreReconcileOutcome,
    OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH, OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH,
    SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH,
};

pub(super) const fn store_output_operation_kind(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

/// Encodes the fixed `144`-byte version-tagged non-secret `SettledOutputSlot` receipt witness carrying zero secret bytes.
pub(super) fn encode_settled_slot_receipt_witness(
    record_version: SettlementOutcomeRecordVersion,
    receipt: &CredentialStoreSlotReceipt,
    settled_fencing_token: FencingToken,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH);
    bytes.push(record_version.tag());
    bytes.push(receipt.member_identifier().tag());
    bytes.push(receipt.operation_kind().tag());
    bytes.push(receipt.slot_subject().kind().tag());
    bytes.push(receipt.wrapping_key_width().tag());
    bytes.push(receipt.resulting_slot_state().tag());
    bytes.push(receipt.outcome_custody_mode().tag());
    bytes.extend_from_slice(&settled_fencing_token.sequence().to_le_bytes());
    bytes.extend_from_slice(receipt.primary_target_slot_id().as_bytes());
    match receipt.related_slot_id() {
        Some(related_slot_id) => {
            bytes.push(2_u8);
            bytes.extend_from_slice(related_slot_id.as_bytes());
        }
        None => {
            bytes.push(1_u8);
            bytes.extend_from_slice(&[0_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]);
        }
    }
    bytes
}

/// Encodes the fixed `68`-byte absent or `79`-byte occupied non-secret `ObservedServiceSettlement` fact payload carrying zero errors and zero secrets.
pub(super) fn encode_observed_slot_fact(
    record_version: SettlementOutcomeRecordVersion,
    member_identifier: CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
    target_slot_id: WrappingKeySlotId,
    observation: CredentialStoreSlotObservation,
) -> Vec<u8> {
    match observation {
        CredentialStoreSlotObservation::Absent => {
            let mut bytes = Vec::with_capacity(OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH);
            bytes.push(record_version.tag());
            bytes.push(member_identifier.tag());
            bytes.push(operation_kind.tag());
            bytes.push(CredentialStoreSlotPresence::Absent.tag());
            bytes.extend_from_slice(target_slot_id.as_bytes());
            bytes
        }
        CredentialStoreSlotObservation::Occupied(slot) => {
            let mut bytes = Vec::with_capacity(OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH);
            bytes.push(record_version.tag());
            bytes.push(member_identifier.tag());
            bytes.push(operation_kind.tag());
            bytes.push(CredentialStoreSlotPresence::Occupied.tag());
            bytes.extend_from_slice(target_slot_id.as_bytes());
            bytes.push(slot.wrapping_key_width.tag());
            bytes.push(slot.lifecycle_state.tag());
            match slot.recorded_fencing_token {
                Some(token) => {
                    bytes.push(2_u8);
                    bytes.extend_from_slice(&token.sequence().to_le_bytes());
                }
                None => {
                    bytes.push(1_u8);
                    bytes.extend_from_slice(&0_u64.to_le_bytes());
                }
            }
            bytes
        }
    }
}

pub(super) fn emit_lease_reclaimed_event(
    configured_lease_duration_millis: u64,
    previous_lapsed_fencing_token: FencingToken,
    reclaimed_fencing_token: FencingToken,
) {
    tracing::info!(
        governed_setting = "timing_policy.lease_duration_millis",
        configured_lease_duration_millis,
        previous_lapsed_fencing_token = previous_lapsed_fencing_token.sequence(),
        reclaimed_fencing_token = reclaimed_fencing_token.sequence(),
        "reclaimed lapsed credential-store stage lease"
    );
}

pub(super) fn emit_ok_outcome_event(
    outcome: &CredentialStoreReconcileOutcome,
    duration_millis: u64,
) {
    let receipt = outcome.slot_receipt();
    tracing::info!(
        outcome = "ok",
        duration_millis,
        resolution = outcome.resolution().name(),
        member_identifier = receipt.member_identifier().name(),
        operation_kind = receipt.operation_kind().name(),
        wrapping_key_width = receipt.wrapping_key_width().name(),
        resulting_slot_state = receipt.resulting_slot_state().name(),
        settled_fencing_token = outcome.settled_fencing_token().sequence(),
        "credential-store reconciliation succeeded"
    );
}

pub(super) fn emit_error_outcome_event(
    error: &CredentialStoreReconcileError,
    duration_millis: u64,
) {
    let recovery = error.recovery_classification();
    tracing::warn!(
        outcome = "error",
        duration_millis,
        recovery_classification = recovery.name(),
        requires_operator_escalation = recovery.requires_operator_escalation(),
        is_durably_settled_failure = recovery.is_durably_settled_failure(),
        "credential-store reconciliation failed"
    );
}
