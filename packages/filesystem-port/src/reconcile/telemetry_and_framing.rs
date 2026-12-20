//! Data-only outcome framing, single-use custody partitioning/commitment, and structured `tracing` telemetry helpers for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, OutcomeOutputSlotDeclaration, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodyValue,
};
use idempotency_store_port::error::IdempotencyStoreRefusalKind;
use idempotency_store_port::port::IdempotencyStoreOutput;
use protocol_products::merkle_commitment::{DecodeMerkleRootParams, MerkleRoot, MerkleRootView};

use crate::acceptance::FilesystemCompositionRefusal;
use crate::declaration::{FilesystemHolderScope, FilesystemOperationKind};
use crate::error::FilesystemRefusalKind;
use crate::port::{FilesystemOperationOutput, FilesystemOutput};

use super::interface::{
    CommittedSummaryBytesReturn, FILESYSTEM_MERKLE_OUTCOME_SUMMARY_BYTES,
    FILESYSTEM_NO_EFFECT_OBSERVED_FACT_BYTES, FILESYSTEM_OUTCOME_FACT_FRAME_VERSION,
    FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES, FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX,
    FilesystemReconcileContextError, FilesystemReconcileError, FilesystemTargetProbeState,
    ReconcileFilesystemStageSuccessReturn, SingleUseCustodyPartitionReturn,
};

pub(super) const fn store_output_operation(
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

pub(super) const fn extract_merkle_root(view: &MerkleRootView) -> Option<MerkleRoot> {
    match view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => Some(*root),
        MerkleRootView::PlaintextAbsent => None,
    }
}

pub(super) fn emit_ceiling_setting_event(refusal: &FilesystemCompositionRefusal) {
    match refusal {
        FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
            requested_max_io_bytes,
            member_max_supported_io_bytes,
        } => {
            tracing::warn!(
                governed_setting = "declaration.max_supported_io_bytes",
                requested_max_io_bytes,
                member_max_supported_io_bytes,
                "filesystem stage max_io_bytes reached member ceiling",
            );
        }
        FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
            requested_deadline_millis,
            member_max_supported_deadline_millis,
        } => {
            tracing::warn!(
                governed_setting = "declaration.max_supported_deadline_millis",
                requested_deadline_millis,
                member_max_supported_deadline_millis,
                "filesystem stage call_deadline_millis reached member ceiling",
            );
        }
        FilesystemCompositionRefusal::HolderScopeMismatch { .. }
        | FilesystemCompositionRefusal::OperationNotAdmitted { .. }
        | FilesystemCompositionRefusal::IncompatiblePathFormForOperation { .. }
        | FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission { .. }
        | FilesystemCompositionRefusal::PathFormNotAdmitted { .. }
        | FilesystemCompositionRefusal::PermissionFormNotAdmitted { .. }
        | FilesystemCompositionRefusal::AtomicWriteFormNotAdmitted { .. }
        | FilesystemCompositionRefusal::SingleUseFormNotAdmitted { .. }
        | FilesystemCompositionRefusal::FinalityNotAdmitted { .. }
        | FilesystemCompositionRefusal::NestedCompensableFinalityOnSagaLeg { .. }
        | FilesystemCompositionRefusal::CrashRepetitionNotAdmitted { .. }
        | FilesystemCompositionRefusal::Declaration(_)
        | FilesystemCompositionRefusal::TargetPathFormMismatch { .. }
        | FilesystemCompositionRefusal::PrincipalIdFormMismatch { .. }
        | FilesystemCompositionRefusal::DeploymentIdFormMismatch { .. }
        | FilesystemCompositionRefusal::PrincipalPermissionFormMismatch { .. }
        | FilesystemCompositionRefusal::MemoryOnlySecretPersistence { .. }
        | FilesystemCompositionRefusal::AtomicWriteFormMismatch { .. }
        | FilesystemCompositionRefusal::SecretPayloadFormMismatch { .. }
        | FilesystemCompositionRefusal::SingleUseFormMismatch { .. }
        | FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement { .. }
        | FilesystemCompositionRefusal::MerkleRootFormMismatch { .. }
        | FilesystemCompositionRefusal::InvalidExecutionScopeForOperation { .. }
        | FilesystemCompositionRefusal::StagingTempScopeMismatch { .. } => {}
    }
}

pub(super) fn emit_lease_reclaimed_event(
    lease_duration_millis: u64,
    previous_lapsed_token: FencingToken,
    reclaimed_fencing_token: FencingToken,
) {
    tracing::info!(
        governed_setting = "store_plan_params.timing_policy.lease_duration_millis",
        lease_duration_millis,
        previous_lapsed_token = previous_lapsed_token.sequence(),
        reclaimed_fencing_token = reclaimed_fencing_token.sequence(),
        "reclaimed lapsed filesystem stage lease",
    );
}

pub(super) fn emit_deadline_setting_event(call_deadline_millis: u64) {
    tracing::warn!(
        governed_setting = "stage_plan_params.call_deadline_millis",
        call_deadline_millis,
        "process-boundary filesystem call deadline elapsed or became ambiguous",
    );
}

pub(super) fn emit_max_io_bytes_setting_event(observed_bytes: u64, max_io_bytes: u64) {
    tracing::warn!(
        governed_setting = "stage_plan_params.max_io_bytes",
        observed_bytes,
        max_io_bytes,
        "filesystem reconcile byte expectation exceeded declared stage max_io_bytes",
    );
}

pub(super) fn emit_ok_outcome_event(
    success: &ReconcileFilesystemStageSuccessReturn,
    duration_millis: u64,
) {
    tracing::info!(
        outcome = "ok",
        duration_millis,
        outcome_kind = success.outcome_kind().name(),
        target_probe_state = success.target_probe_state().name(),
    );
}

pub(super) fn emit_err_outcome_event(error: &FilesystemReconcileError, duration_millis: u64) {
    let reconcile_disposition = error.reconcile_disposition().name();
    let requires_operator_escalation = error.requires_operator_escalation();
    match error {
        FilesystemReconcileError::TargetProbePort(fs_err)
        | FilesystemReconcileError::FilesystemPort(fs_err)
        | FilesystemReconcileError::SupersededStagingCleanupPort(fs_err) => {
            tracing::warn!(
                outcome = "err",
                duration_millis,
                reconcile_disposition,
                requires_operator_escalation,
                filesystem_disposition = fs_err.disposition().name(),
                filesystem_refusal_kind = fs_err
                    .refusal_kind()
                    .map_or("member_source", FilesystemRefusalKind::name),
            );
        }
        FilesystemReconcileError::IdempotencyStore(store_err) => {
            let view = store_err.instrumentation_summary();
            tracing::warn!(
                outcome = "err",
                duration_millis,
                reconcile_disposition,
                requires_operator_escalation,
                store_disposition = view.disposition.name(),
                store_operation_kind = view.operation_kind.name(),
                store_cause_kind = view.cause_kind.name(),
                store_refusal_kind = view
                    .refusal_kind
                    .map_or("member_source", IdempotencyStoreRefusalKind::name),
            );
        }
        FilesystemReconcileError::UnselectedFilesystemIdentifier { .. }
        | FilesystemReconcileError::ExecutionContext(_)
        | FilesystemReconcileError::Declaration(_)
        | FilesystemReconcileError::FilesystemPortConstruction(_)
        | FilesystemReconcileError::DeploymentIdentityReceipt(_)
        | FilesystemReconcileError::MerkleCommitmentReceipt(_)
        | FilesystemReconcileError::IdempotencyPrimitive(_)
        | FilesystemReconcileError::IdempotencyDeclaration(_)
        | FilesystemReconcileError::StageAcceptance(_)
        | FilesystemReconcileError::TargetProbeAcceptance(_)
        | FilesystemReconcileError::StagingCleanupAcceptance(_)
        | FilesystemReconcileError::SingleUseWrapperCommit(_)
        | FilesystemReconcileError::SingleUseDeploymentCommit(_)
        | FilesystemReconcileError::UnexpectedStoreOutput { .. }
        | FilesystemReconcileError::TargetStateConflict { .. }
        | FilesystemReconcileError::EmittedFilesystemOutputMismatch { .. } => {
            tracing::warn!(
                outcome = "err",
                duration_millis,
                reconcile_disposition,
                requires_operator_escalation,
            );
        }
    }
}

pub(super) fn prepare_settlement_single_use_custody(
    in_flight_custody_slots: Vec<SingleUseCustodySlot>,
    expected_output_slot: OutcomeOutputSlotDeclaration,
) -> SingleUseCustodyPartitionReturn {
    let mut single_use_output_custody = Vec::new();
    for slot in in_flight_custody_slots {
        let slot_index = usize::from(slot.slot_index());
        let slot_form = slot.slot_form();
        if expected_output_slot.custody_mode().is_single_use()
            && single_use_output_custody.is_empty()
            && expected_output_slot.single_use_custody_form() == Some(slot_form)
        {
            if slot.slot_index() == FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX {
                single_use_output_custody.push(slot);
            } else {
                let reindexed =
                    SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                        slot_index: FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX,
                        slot_form,
                        value: slot.into_value(),
                    })
                    .map_err(|rej| {
                        FilesystemReconcileError::IdempotencyDeclaration(rej.reason().clone())
                    })?;
                single_use_output_custody.push(reindexed);
            }
            continue;
        }
        match slot.into_value() {
            SingleUseCustodyValue::RawWrapper(wrapper) => {
                let _receipt = wrapper
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    })
                    .map_err(|err| {
                        FilesystemReconcileError::SingleUseWrapperCommit(Box::new(err))
                    })?;
            }
            SingleUseCustodyValue::DeploymentAllocation(dep_alloc) => {
                let _outcome = dep_alloc
                    .commit(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    })
                    .map_err(|err| {
                        FilesystemReconcileError::SingleUseDeploymentCommit(Box::new(err))
                    })?;
            }
            SingleUseCustodyValue::IssuanceSecret(_)
            | SingleUseCustodyValue::SignedIntent(_)
            | SingleUseCustodyValue::ClaimVoucher(_) => {
                return Err(FilesystemReconcileError::ExecutionContext(
                    FilesystemReconcileContextError::UnsupportedFilesystemCustodySlotForm {
                        slot_index,
                        slot_form,
                    },
                ));
            }
        }
    }
    Ok(single_use_output_custody)
}

pub(super) fn encode_committed_output_summary(
    filesystem_output: &FilesystemOutput,
    active_fencing_token: FencingToken,
) -> CommittedSummaryBytesReturn {
    let holder_scope = filesystem_output.output_form().holder_scope();
    let operation_kind = filesystem_output.output_form().operation_kind();
    let applied_permission = filesystem_output.applied_permission();

    let (settlement_tag, auxiliary_state_tag, committed_bytes, optional_merkle_root) =
        match filesystem_output.detail() {
            FilesystemOperationOutput::DirectoryEnsured {
                created_directory,
                staging_directory_ensured,
            } => (
                u8::from(*created_directory),
                u8::from(*staging_directory_ensured),
                0_u64,
                None,
            ),
            FilesystemOperationOutput::AtomicWriteCommitted(outcome) => {
                let root = if let Some(merkle_product) = outcome.optional_verified_merkle_root() {
                    let decoded = merkle_product
                        .decode_receipt(DecodeMerkleRootParams {
                            accepted_form: merkle_product.form(),
                        })
                        .map_err(FilesystemReconcileError::MerkleCommitmentReceipt)?;
                    extract_merkle_root(&decoded.view)
                } else {
                    None
                };
                (
                    outcome.settlement_kind().wire_code(),
                    outcome.provisional_backup_state().wire_code(),
                    outcome.committed_byte_length(),
                    root,
                )
            }
            FilesystemOperationOutput::ProvisionalWriteFinalized {
                retired_backup_file,
                ..
            } => (1_u8, u8::from(*retired_backup_file), 0_u64, None),
            FilesystemOperationOutput::ProvisionalWriteCompensated {
                rollback_mode,
                restored_or_removed,
                ..
            } => (
                rollback_mode.wire_code(),
                u8::from(*restored_or_removed),
                0_u64,
                None,
            ),
            FilesystemOperationOutput::ScopedEntryRemoved {
                existed_prior_to_removal,
            } => (1_u8, u8::from(*existed_prior_to_removal), 0_u64, None),
            FilesystemOperationOutput::ReadEntry(_) => (0_u8, 0_u8, 0_u64, None),
        };

    let capacity = if optional_merkle_root.is_some() {
        FILESYSTEM_MERKLE_OUTCOME_SUMMARY_BYTES
    } else {
        FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES
    };
    let mut buf = Vec::with_capacity(capacity);
    buf.extend_from_slice(&[
        FILESYSTEM_OUTCOME_FACT_FRAME_VERSION,
        holder_scope.wire_code(),
        operation_kind.wire_code(),
        applied_permission.wire_code(),
        settlement_tag,
        auxiliary_state_tag,
        0_u8,
        0_u8,
    ]);
    buf.extend_from_slice(&committed_bytes.to_le_bytes());
    buf.extend_from_slice(&active_fencing_token.sequence().to_le_bytes());
    if let Some(root) = optional_merkle_root {
        buf.extend_from_slice(&root.to_bytes());
    }
    Ok(buf)
}

pub(super) fn encode_no_effect_observed_fact(
    holder_scope: FilesystemHolderScope,
    operation_kind: FilesystemOperationKind,
    target_probe_state: FilesystemTargetProbeState,
    staging_temp_cleaned: bool,
    previous_lapsed_token: FencingToken,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(FILESYSTEM_NO_EFFECT_OBSERVED_FACT_BYTES);
    buf.extend_from_slice(&[
        FILESYSTEM_OUTCOME_FACT_FRAME_VERSION,
        holder_scope.wire_code(),
        operation_kind.wire_code(),
        target_probe_state.wire_code(),
        u8::from(staging_temp_cleaned),
        0_u8,
        0_u8,
        0_u8,
    ]);
    buf.extend_from_slice(&previous_lapsed_token.sequence().to_le_bytes());
    buf
}
