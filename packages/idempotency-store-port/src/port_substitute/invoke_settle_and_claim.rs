//! `SettleStageOutcome` and `ClaimSingleUseOutputs` handlers for [`super::IdempotencyStorePortSubstitute`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettlementOutcomeKind,
    SettlementOutcomePayload,
};

use crate::declaration::{
    ClassifiedFencingCheck, ClassifiedOutcomeRecord, ClassifiedStagePayload,
    FencingCheckFromRecordKeyParams, IdempotencyStoreOperationKind, NamespacedFencingCheck,
    NamespacedRecordKey, NamespacedRecordKeyPartsParams, NonCurrentFencingWitness,
    ObservedSettlementOutcomeRecord, StagePayloadComparison, StagePayloadFromStageKeyParams,
    StagePayloadMismatchWitness,
};
use crate::error::{
    AlreadyClaimedOutputContext, AlreadyClaimedOutputFromSlotParams, IdempotencyStoreError,
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreStageOperationKind,
    IdempotencyStoreStageSlotKind, IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContext,
    KeyPayloadMismatchFromWitnessParams, OperationScopedReceiptSlot, RecordAlreadySettledContext,
    RecordAlreadySettledFromRecordParams, RecordNotFoundContext, RecordNotFoundFromKeyParams,
    RecordNotSettledContext, RecordNotSettledFromStageLeaseParams, RecoveredSingleUseInputs,
    ReplayedFailureErrorParams, SettledRecordConflictSource, SingleUseOutputCustodyMode,
    SupersededFencingTokenContext, SupersededTokenFromWitnessParams,
};
use crate::port::{
    ClaimSingleUseOutputsRequest, IdempotencyStoreOutput, IdempotencyStorePortReturn,
    SettleStageOutcomeRequest, SettledOutputSlotClaimEntry, SettledOutputSlotStatus,
    SingleUseOutputsClaimedResponse, StageOutcomeSettledResponse,
};

use super::custody_codec::{
    persist_custody_slots, reconstruct_custody_slot, scrub_persisted_slot, scrub_persisted_slots,
};
use super::intake_and_tracing::{
    emit_error_outcome_event, post_custody_member_err, pre_custody_member_err,
    pre_custody_receipt_err, pre_custody_refusal_err,
};
use super::interface::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
};
use super::interface_contract::PersistedCustodyBatch;
use super::interface_substitute::{PersistedCustodySlot, StoredSettledStage, StoredStageRecord};
use super::invoke_stage::{InvokeContext, outcome_record_compatible_with_expected_form};

pub(super) fn handle_settle_stage_outcome(
    ctx: InvokeContext<'_>,
    req: SettleStageOutcomeRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::SettleStageOutcome;
    let member_id = ctx.substitute.declaration.identifier();
    let namespace = ctx.plan_params.namespace().clone();
    let stage_key = req.outcome_record.stage_key();
    let timing = ctx.plan_params.timing_policy();

    let Some(existing_ref) = ctx
        .state
        .stage_records
        .get(&namespace)
        .and_then(|ns_map| ns_map.get(&stage_key))
    else {
        let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
            namespace,
            key: stage_key,
        });
        let nf_ctx =
            RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams { record_key });
        return Err(pre_custody_refusal_err(
            op,
            member_id,
            IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
            req.single_use_output_custody,
        ));
    };

    let in_flight_ref = match existing_ref {
        StoredStageRecord::Settled(settled) => {
            let already_ctx = RecordAlreadySettledContext::from_settled_record(
                RecordAlreadySettledFromRecordParams {
                    source: SettledRecordConflictSource::StageOutcome(Box::new(
                        settled.outcome_record.clone(),
                    )),
                },
            );
            return Err(pre_custody_refusal_err(
                op,
                member_id,
                IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(already_ctx)),
                req.single_use_output_custody,
            ));
        }
        StoredStageRecord::InFlight(in_flight) => in_flight,
    };

    let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
        namespace: namespace.clone(),
        key: stage_key,
    });
    let fencing_check = NamespacedFencingCheck::from_record_key(FencingCheckFromRecordKeyParams {
        record_key,
        presented_token: req.fencing_token,
        current_grant: in_flight_ref.lease.active_fencing_token(),
    });
    if let ClassifiedFencingCheck::RejectedNonCurrent(witness) =
        NonCurrentFencingWitness::classify(fencing_check)
    {
        let sup_ctx = SupersededFencingTokenContext::from_non_current_witness(
            SupersededTokenFromWitnessParams { witness },
        );
        return Err(pre_custody_refusal_err(
            op,
            member_id,
            IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(sup_ctx)),
            req.single_use_output_custody,
        ));
    }

    let cmp = StagePayloadComparison::from_stage_key(StagePayloadFromStageKeyParams {
        stage_key: in_flight_ref.lease.namespaced_stage_key().clone(),
        recorded_fingerprint: in_flight_ref.input_fingerprint.composite_fingerprint(),
        presented_fingerprint: req.outcome_record.input_fingerprint(),
        recorded_deduplication: in_flight_ref.deduplication_identity.clone(),
        presented_deduplication: req.outcome_record.deduplication_identity().cloned(),
    });
    if let ClassifiedStagePayload::Mismatched(witness) = StagePayloadMismatchWitness::classify(cmp)
    {
        let mismatch_ctx =
            KeyPayloadMismatchContext::from_mismatch_witness(KeyPayloadMismatchFromWitnessParams {
                witness: *witness,
            });
        return Err(pre_custody_refusal_err(
            op,
            member_id,
            IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(mismatch_ctx)),
            req.single_use_output_custody,
        ));
    }

    if !outcome_record_compatible_with_expected_form(
        &req.outcome_record,
        &in_flight_ref.expected_outcome_form,
    ) {
        return Err(pre_custody_receipt_err(
            member_id,
            OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
            },
            None,
            req.single_use_output_custody,
        ));
    }

    let settled_at_unix_millis = req
        .outcome_record
        .settled_at_unix_millis()
        .max(ctx.state.current_unix_millis);
    let retention_expires_at_unix_millis =
        match timing.retention_expires_at_unix_millis(settled_at_unix_millis) {
            Ok(deadline) => deadline,
            Err(err) => {
                return Err(pre_custody_receipt_err(
                    member_id,
                    OperationScopedReceiptSlot::Universal {
                        operation_kind: op,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                    },
                    Some(err),
                    req.single_use_output_custody,
                ));
            }
        };

    if ctx.state.active_state == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted { operation_kind: op },
        ));
    }

    let (outcome_kind, observed_fact_kind) = match req.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { .. } => {
            (SettlementOutcomeKind::OutputProducts, None)
        }
        SettlementOutcomePayload::ObservedSettlement(obs) => (
            SettlementOutcomeKind::ObservedServiceSettlement,
            Some(obs.fact_kind()),
        ),
    };

    let mut released_slots = Vec::new();
    if observed_fact_kind == Some(ObservedSettlementFactKind::NoEffectObserved) {
        for persisted in &in_flight_ref.custody_slots {
            match reconstruct_custody_slot(&ctx.substitute.wrapping_key, persisted) {
                Ok(slot) => released_slots.push(slot),
                Err(member_error) => {
                    return Err(post_custody_member_err(
                        IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        op,
                        member_id,
                        member_error,
                    ));
                }
            }
        }
    }

    let (persisted_outputs, output_custody_confirmations) = match persist_custody_slots(
        &ctx.substitute.wrapping_key,
        &mut ctx.state.next_cipher_nonce,
        req.single_use_output_custody,
    ) {
        Ok(PersistedCustodyBatch {
            persisted_slots,
            confirmations,
        }) => (persisted_slots, confirmations),
        Err(member_error) => {
            return Err(post_custody_member_err(
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                op,
                member_id,
                member_error,
            ));
        }
    };

    let newly_encrypted_outputs = u32::try_from(
        persisted_outputs
            .iter()
            .filter(|slot| slot.encrypted_at_rest)
            .count(),
    )
    .unwrap_or(u32::MAX);

    let mut unclaimed_output_slots: BTreeMap<u16, PersistedCustodySlot> = BTreeMap::new();
    for slot in persisted_outputs {
        unclaimed_output_slots.insert(slot.slot_index, slot);
    }

    let output_slot_statuses: Vec<SettledOutputSlotClaimEntry> = req
        .outcome_record
        .output_slot_declarations()
        .iter()
        .copied()
        .map(|declaration| {
            let status = if declaration.custody_mode().is_single_use() {
                SettledOutputSlotStatus::SingleUseUnclaimed
            } else {
                SettledOutputSlotStatus::MultiUseAvailable
            };
            SettledOutputSlotClaimEntry {
                declaration,
                status,
            }
        })
        .collect();

    let encrypted_multi_use_slot_count = u32::try_from(
        req.outcome_record
            .output_slot_declarations()
            .iter()
            .filter(|decl| decl.custody_mode() == OutputSlotCustodyMode::EncryptedMultiUse)
            .count(),
    )
    .unwrap_or(u32::MAX);

    let mut erased_inputs: u32 = 0;
    if let Some(ns_map) = ctx.state.stage_records.get_mut(&namespace)
        && let Some(StoredStageRecord::InFlight(in_flight)) = ns_map.get_mut(&stage_key)
    {
        erased_inputs = scrub_persisted_slots(&mut in_flight.custody_slots);
    }
    ctx.state.active_encrypted_custody_slot_count = ctx
        .state
        .active_encrypted_custody_slot_count
        .saturating_sub(erased_inputs)
        .saturating_add(newly_encrypted_outputs);
    ctx.state.erased_encrypted_custody_slot_count = ctx
        .state
        .erased_encrypted_custody_slot_count
        .saturating_add(erased_inputs);

    let settled_fencing_token = req.fencing_token;
    ctx.state
        .stage_records
        .entry(namespace)
        .or_default()
        .insert(
            stage_key,
            StoredStageRecord::Settled(Box::new(StoredSettledStage {
                outcome_record: req.outcome_record,
                retention_expires_at_unix_millis,
                output_slot_statuses,
                unclaimed_output_slots,
                encrypted_multi_use_slot_count,
            })),
        );

    if ctx.state.active_state == IdempotencyStoreSubstituteState::PostSettlementNotificationLost {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::SettledPostEffect,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped { operation_kind: op },
        ));
    }

    Ok(IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
        StageOutcomeSettledResponse {
            output_form: ctx.output_form,
            stage_key,
            settled_fencing_token,
            outcome_kind,
            observed_fact_kind,
            settled_at_unix_millis,
            retention_expires_at_unix_millis,
            output_custody_confirmations,
            released_unconsumed_inputs: RecoveredSingleUseInputs::from_custody_slots(
                released_slots,
            ),
        },
    )))
}

pub(super) fn handle_claim_single_use_outputs(
    ctx: InvokeContext<'_>,
    req: ClaimSingleUseOutputsRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::ClaimSingleUseOutputs;
    let member_id = ctx.substitute.declaration.identifier();
    let namespace = ctx.plan_params.namespace().clone();
    let claimed_at_unix_millis = ctx.state.current_unix_millis;

    if ctx.state.active_state == IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion {
        return Err(pre_custody_member_err(
            IdempotencyStorePreCustodyDisposition::ValueRefusal,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::UnreadableRetainedRecordVersion {
                unsupported_version_tag: UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
            },
            Vec::new(),
        ));
    }

    let Some(existing) = ctx
        .state
        .stage_records
        .get_mut(&namespace)
        .and_then(|ns_map| ns_map.get_mut(&req.stage_key))
    else {
        let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
            namespace,
            key: req.stage_key,
        });
        let nf_ctx =
            RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams { record_key });
        return Err(pre_custody_refusal_err(
            op,
            member_id,
            IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
            Vec::new(),
        ));
    };

    let settled = match existing {
        StoredStageRecord::InFlight(in_flight) => {
            let ns_ctx = RecordNotSettledContext::from_in_flight_stage(
                RecordNotSettledFromStageLeaseParams {
                    lease: in_flight.lease.clone(),
                },
            );
            return Err(pre_custody_refusal_err(
                op,
                member_id,
                IdempotencyStorePreCustodyRefusal::RecordNotSettled(Box::new(ns_ctx)),
                Vec::new(),
            ));
        }
        StoredStageRecord::Settled(settled) => settled,
    };

    if let ClassifiedOutcomeRecord::ObservedSettlement(observed) =
        ObservedSettlementOutcomeRecord::classify(settled.outcome_record.clone())
    {
        let err = IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: op,
            member_identifier: Some(member_id),
            observed_outcome: *observed,
        });
        emit_error_outcome_event(&err);
        return Err(err);
    }

    for requested in &req.requested_slots {
        let Some(entry) = settled
            .output_slot_statuses
            .iter()
            .find(|entry| entry.declaration.slot_index() == requested.slot_index())
        else {
            return Err(pre_custody_receipt_err(
                member_id,
                OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                    rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                },
                None,
                Vec::new(),
            ));
        };
        if entry.declaration != *requested {
            return Err(pre_custody_receipt_err(
                member_id,
                OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                    rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                },
                None,
                Vec::new(),
            ));
        }
        match entry.status {
            SettledOutputSlotStatus::SingleUseUnclaimed => {}
            SettledOutputSlotStatus::SingleUseAlreadyClaimed => {
                let single_use_mode = match entry.declaration.custody_mode() {
                    OutputSlotCustodyMode::PublicSingleUseClaimOnce => {
                        SingleUseOutputCustodyMode::PublicClaimOnce
                    }
                    OutputSlotCustodyMode::EncryptedSingleUseClaimOnce => {
                        SingleUseOutputCustodyMode::EncryptedClaimOnce
                    }
                    OutputSlotCustodyMode::PublicMultiUse
                    | OutputSlotCustodyMode::EncryptedMultiUse => {
                        return Err(pre_custody_receipt_err(
                            member_id,
                            OperationScopedReceiptSlot::StageTable {
                                stage_operation:
                                    IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                                rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                            },
                            None,
                            Vec::new(),
                        ));
                    }
                };
                let claimed_ctx = AlreadyClaimedOutputContext::from_claimed_slot(
                    AlreadyClaimedOutputFromSlotParams {
                        stage_key: settled.outcome_record.namespaced_stage_key(),
                        slot_index: requested.slot_index(),
                        custody_mode: single_use_mode,
                    },
                );
                return Err(pre_custody_refusal_err(
                    op,
                    member_id,
                    IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(Box::new(
                        claimed_ctx,
                    )),
                    Vec::new(),
                ));
            }
            SettledOutputSlotStatus::MultiUseAvailable => {
                return Err(pre_custody_receipt_err(
                    member_id,
                    OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                        rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                    },
                    None,
                    Vec::new(),
                ));
            }
        }
    }

    if ctx.state.active_state == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted { operation_kind: op },
        ));
    }

    let mut claimed_slots = Vec::with_capacity(req.requested_slots.len());
    for requested in &req.requested_slots {
        let Some(persisted) = settled.unclaimed_output_slots.get(&requested.slot_index()) else {
            return Err(post_custody_member_err(
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                op,
                member_id,
                IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed {
                    slot_index: requested.slot_index(),
                },
            ));
        };
        match reconstruct_custody_slot(&ctx.substitute.wrapping_key, persisted) {
            Ok(slot) => claimed_slots.push(slot),
            Err(member_error) => {
                return Err(post_custody_member_err(
                    IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    op,
                    member_id,
                    member_error,
                ));
            }
        }
    }

    let mut erased_count: u32 = 0;
    for requested in &req.requested_slots {
        if let Some(mut removed) = settled
            .unclaimed_output_slots
            .remove(&requested.slot_index())
            && scrub_persisted_slot(&mut removed)
        {
            erased_count = erased_count.saturating_add(1);
        }
        if let Some(entry) = settled
            .output_slot_statuses
            .iter_mut()
            .find(|entry| entry.declaration.slot_index() == requested.slot_index())
        {
            entry.status = SettledOutputSlotStatus::SingleUseAlreadyClaimed;
        }
    }
    ctx.state.active_encrypted_custody_slot_count = ctx
        .state
        .active_encrypted_custody_slot_count
        .saturating_sub(erased_count);
    ctx.state.erased_encrypted_custody_slot_count = ctx
        .state
        .erased_encrypted_custody_slot_count
        .saturating_add(erased_count);

    if ctx.state.active_state == IdempotencyStoreSubstituteState::PostSettlementNotificationLost {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::SettledPostEffect,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped { operation_kind: op },
        ));
    }

    Ok(IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
        SingleUseOutputsClaimedResponse {
            output_form: ctx.output_form,
            stage_key: req.stage_key,
            claimed_at_unix_millis,
            claimed_outputs: RecoveredSingleUseInputs::from_custody_slots(claimed_slots),
        },
    )))
}
