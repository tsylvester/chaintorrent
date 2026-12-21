//! Pre-store validation and durable store settled-replay / reclaimed-in-flight integrity verifiers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, FencingTokenComparison, IdempotencyScopeKind,
    MIN_ISSUED_AT_UNIX_MILLIS,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUsePayloadKind,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyRecordTableKind, ServiceDeduplicationIdentity,
    SingleUseCustodySlot, SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use idempotency_store_port::error::RecoveredSingleUseSlotSummary;
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStage, SettledStageReplay, StageResumedOrReplayResponse,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, EntitlementIdReceiptParams,
    IntervalIndexReceiptParams, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};

use crate::declaration::{
    SEED_HOST_DEDUP_CUSTOMIZATION, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationIdentityConstructorParams,
};
use crate::error::SeedHostBoundaryError;

use super::interface::{
    SeedHostReconcileParams, SeedHostReconcilePayload, SeedHostReconcileValidationError,
    SeedHostStoreRecordIntegrityError, SeedHostStoreRecordIntegrityKind,
};

pub(super) type PreStoreValidationReturn =
    Result<Vec<SingleUseCustodySlotForm>, SeedHostReconcileValidationError>;

pub(super) type SettledReplayIntegrityReturn = Result<(), Box<SeedHostStoreRecordIntegrityError>>;

pub(super) type ReclaimedIntegrityReturn =
    Result<SeedHostDeduplicationIdentity, Box<SeedHostStoreRecordIntegrityError>>;

pub(super) fn validate_pre_store_inputs(
    params: &SeedHostReconcileParams,
    payload: &SeedHostReconcilePayload,
) -> PreStoreValidationReturn {
    let operation = params.seed_host_plan_params.operation();
    if !operation.is_irreversible() {
        return Err(
            SeedHostReconcileValidationError::ReadOnlyOperationNotReconcilable { operation },
        );
    }
    let scope_kind = payload.stage_key.scope_kind();
    if !IdempotencyRecordTableKind::StageLeasesAndOutcomes.admits_scope_kind(scope_kind) {
        return Err(SeedHostReconcileValidationError::SagaRunKeyScopeForbidden { scope_kind });
    }
    if payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(SeedHostReconcileValidationError::ZeroReconcileStartTimestamp);
    }

    match params.expected_outcome_form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
            for slot in output_slots {
                let custody_mode = slot.custody_mode();
                if custody_mode.is_single_use() || custody_mode.is_encrypted_at_rest() {
                    return Err(
                        SeedHostReconcileValidationError::SingleUseOrEncryptedOutcomeOutputForbidden {
                            slot_index: slot.slot_index(),
                            custody_mode,
                        },
                    );
                }
            }
        }
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {}
    }

    match payload.seed_host_input_form.single_use_ticket_form() {
        None => Ok(Vec::new()),
        Some(ticket_form) => {
            match ticket_form.payload_kind() {
                SingleUsePayloadKind::Secret => {
                    return Err(
                        SeedHostReconcileValidationError::InvalidSingleUseTicketDescriptor {
                            ticket_form,
                        },
                    );
                }
                SingleUsePayloadKind::Public => {}
            }
            match ticket_form.public_material_kind() {
                Some(PublicSingleUseMaterialKind::DeploymentId) => {
                    if ticket_form.declared_byte_length() != VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES
                    {
                        return Err(
                            SeedHostReconcileValidationError::InvalidSingleUseTicketDescriptor {
                                ticket_form,
                            },
                        );
                    }
                    Ok(vec![SingleUseCustodySlotForm::DeploymentAllocation(
                        DeploymentIdFormDescriptor::CanonicalBytes64,
                    )])
                }
                Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce) => {
                    Ok(vec![SingleUseCustodySlotForm::RawWrapper(ticket_form)])
                }
                None
                | Some(
                    PublicSingleUseMaterialKind::PayloadCipherIv
                    | PublicSingleUseMaterialKind::SignedIntent
                    | PublicSingleUseMaterialKind::ClaimVoucher,
                ) => Err(
                    SeedHostReconcileValidationError::InvalidSingleUseTicketDescriptor {
                        ticket_form,
                    },
                ),
            }
        }
    }
}

pub(super) type ExtractResumedReturn =
    Result<Box<StageResumedOrReplayResponse>, Box<SeedHostStoreRecordIntegrityError>>;

pub(super) fn extract_resumed_or_replay(
    stage_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    store_output: IdempotencyStoreOutput,
) -> ExtractResumedReturn {
    match store_output {
        IdempotencyStoreOutput::StageResumedOrReplay(response) => Ok(response),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err(Box::new(SeedHostStoreRecordIntegrityError {
                stage_key,
                active_fencing_token: None,
                integrity_kind: SeedHostStoreRecordIntegrityKind::UnexpectedStoreOutputVariant,
                custodied_slot_summaries: Vec::new(),
                boundary_source: None,
            }))
        }
    }
}

pub(super) fn verify_settled_replay_integrity(
    params: &SeedHostReconcileParams,
    payload: &SeedHostReconcilePayload,
    settled_replay: &SettledStageReplay,
) -> SettledReplayIntegrityReturn {
    let record = &settled_replay.outcome_record;
    if record.stage_key() != payload.stage_key {
        return Err(Box::new(SeedHostStoreRecordIntegrityError {
            stage_key: payload.stage_key,
            active_fencing_token: None,
            integrity_kind: SeedHostStoreRecordIntegrityKind::StageKeyMismatch,
            custodied_slot_summaries: Vec::new(),
            boundary_source: None,
        }));
    }
    if record.namespace() != params.store_plan_params.namespace() {
        return Err(Box::new(SeedHostStoreRecordIntegrityError {
            stage_key: payload.stage_key,
            active_fencing_token: None,
            integrity_kind: SeedHostStoreRecordIntegrityKind::NamespaceMismatch,
            custodied_slot_summaries: Vec::new(),
            boundary_source: None,
        }));
    }
    if !record.matches_form(&params.expected_outcome_form) {
        return Err(Box::new(SeedHostStoreRecordIntegrityError {
            stage_key: payload.stage_key,
            active_fencing_token: None,
            integrity_kind: SeedHostStoreRecordIntegrityKind::SettledOutcomeFormMismatch,
            custodied_slot_summaries: Vec::new(),
            boundary_source: None,
        }));
    }
    Ok(())
}

fn summarize_custody_slots(slots: &[SingleUseCustodySlot]) -> Vec<RecoveredSingleUseSlotSummary> {
    slots
        .iter()
        .map(|slot| {
            RecoveredSingleUseSlotSummary::from_slot_form(slot.slot_index(), slot.slot_form())
        })
        .collect()
}

fn build_reclaimed_integrity_error(
    payload: &SeedHostReconcilePayload,
    resumed: &ResumedInFlightStage,
    integrity_kind: SeedHostStoreRecordIntegrityKind,
    boundary_source: Option<SeedHostBoundaryError>,
) -> Box<SeedHostStoreRecordIntegrityError> {
    Box::new(SeedHostStoreRecordIntegrityError {
        stage_key: payload.stage_key,
        active_fencing_token: Some(resumed.active_fencing_token),
        integrity_kind,
        custodied_slot_summaries: summarize_custody_slots(&resumed.in_flight_custody_slots),
        boundary_source,
    })
}

pub(super) fn verify_reclaimed_stage_integrity(
    params: &SeedHostReconcileParams,
    payload: &SeedHostReconcilePayload,
    expected_custody_slots: &[SingleUseCustodySlotForm],
    resumed: &ResumedInFlightStage,
) -> ReclaimedIntegrityReturn {
    if resumed.stage_key != payload.stage_key {
        return Err(build_reclaimed_integrity_error(
            payload,
            resumed,
            SeedHostStoreRecordIntegrityKind::StageKeyMismatch,
            None,
        ));
    }
    if resumed
        .previous_lapsed_token
        .compare_to_grant(resumed.active_fencing_token)
        != FencingTokenComparison::Superseded
    {
        return Err(build_reclaimed_integrity_error(
            payload,
            resumed,
            SeedHostStoreRecordIntegrityKind::NonMonotonicFencingGrant,
            None,
        ));
    }
    if resumed.in_flight_custody_slots.len() != expected_custody_slots.len() {
        return Err(build_reclaimed_integrity_error(
            payload,
            resumed,
            SeedHostStoreRecordIntegrityKind::CustodySlotCountMismatch,
            None,
        ));
    }

    for (idx, (slot, &expected_form)) in resumed
        .in_flight_custody_slots
        .iter()
        .zip(expected_custody_slots.iter())
        .enumerate()
    {
        let expected_index = u16::try_from(idx).map_err(|_| {
            build_reclaimed_integrity_error(
                payload,
                resumed,
                SeedHostStoreRecordIntegrityKind::CustodySlotIndexMismatch,
                None,
            )
        })?;
        if slot.slot_index() != expected_index {
            return Err(build_reclaimed_integrity_error(
                payload,
                resumed,
                SeedHostStoreRecordIntegrityKind::CustodySlotIndexMismatch,
                None,
            ));
        }
        if slot.slot_form() != expected_form {
            return Err(build_reclaimed_integrity_error(
                payload,
                resumed,
                SeedHostStoreRecordIntegrityKind::CustodySlotFormMismatch,
                None,
            ));
        }
        match (expected_form, slot.borrow_value()) {
            (
                SingleUseCustodySlotForm::DeploymentAllocation(accepted_form),
                SingleUseCustodyValue::DeploymentAllocation(dep_alloc),
            ) => {
                if let Err(err) =
                    dep_alloc.decode_receipt(DeploymentIdReceiptParams { accepted_form })
                {
                    return Err(build_reclaimed_integrity_error(
                        payload,
                        resumed,
                        SeedHostStoreRecordIntegrityKind::CustodyPayloadConformanceFailed,
                        Some(SeedHostBoundaryError::DeploymentIdentity(err)),
                    ));
                }
            }
            (
                SingleUseCustodySlotForm::RawWrapper(accepted_form),
                SingleUseCustodyValue::RawWrapper(wrapper),
            ) => {
                if let Err(err) =
                    wrapper.inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                {
                    return Err(build_reclaimed_integrity_error(
                        payload,
                        resumed,
                        SeedHostStoreRecordIntegrityKind::CustodyPayloadConformanceFailed,
                        Some(SeedHostBoundaryError::SingleUseWrapper(err)),
                    ));
                }
            }
            (
                SingleUseCustodySlotForm::DeploymentAllocation(_)
                | SingleUseCustodySlotForm::RawWrapper(_)
                | SingleUseCustodySlotForm::IssuanceSecret(_)
                | SingleUseCustodySlotForm::SignedIntent(_)
                | SingleUseCustodySlotForm::ClaimVoucher(_),
                SingleUseCustodyValue::RawWrapper(_)
                | SingleUseCustodyValue::DeploymentAllocation(_)
                | SingleUseCustodyValue::IssuanceSecret(_)
                | SingleUseCustodyValue::SignedIntent(_)
                | SingleUseCustodyValue::ClaimVoucher(_),
            ) => {
                return Err(build_reclaimed_integrity_error(
                    payload,
                    resumed,
                    SeedHostStoreRecordIntegrityKind::CustodySlotFormMismatch,
                    None,
                ));
            }
        }
    }

    if let Some(dedup) = &resumed.recorded_deduplication {
        match dedup {
            ServiceDeduplicationIdentity::ChainIntent { .. }
            | ServiceDeduplicationIdentity::ClaimVoucher { .. }
            | ServiceDeduplicationIdentity::KeyRotation { .. } => {
                return Err(build_reclaimed_integrity_error(
                    payload,
                    resumed,
                    SeedHostStoreRecordIntegrityKind::ForeignDeduplicationDomain,
                    None,
                ));
            }
            ServiceDeduplicationIdentity::MerkleArtifact { artifact_root } => {
                if artifact_root.scheme_id() != params.seed_host_plan_params.commitment_scheme_id()
                {
                    return Err(build_reclaimed_integrity_error(
                        payload,
                        resumed,
                        SeedHostStoreRecordIntegrityKind::DeduplicationSchemeMismatch,
                        None,
                    ));
                }
            }
            ServiceDeduplicationIdentity::RegistryDeployment {
                deployment_id,
                entitlement_id,
                interval_index,
                ..
            } => {
                if let Err(err) = deployment_id.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deployment_id.form_descriptor(),
                }) {
                    return Err(build_reclaimed_integrity_error(
                        payload,
                        resumed,
                        SeedHostStoreRecordIntegrityKind::DeduplicationPayloadConformanceFailed,
                        Some(SeedHostBoundaryError::DeploymentIdentity(err)),
                    ));
                }
                if let Some(ent) = entitlement_id
                    && let Err(err) = ent.decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: ent.form_descriptor(),
                    })
                {
                    return Err(build_reclaimed_integrity_error(
                        payload,
                        resumed,
                        SeedHostStoreRecordIntegrityKind::DeduplicationPayloadConformanceFailed,
                        Some(SeedHostBoundaryError::DeploymentIdentity(err)),
                    ));
                }
                if let Some(interval) = interval_index
                    && let Err(err) = interval.decode_receipt(IntervalIndexReceiptParams {
                        accepted_form: interval.form_descriptor(),
                    })
                {
                    return Err(build_reclaimed_integrity_error(
                        payload,
                        resumed,
                        SeedHostStoreRecordIntegrityKind::DeduplicationPayloadConformanceFailed,
                        Some(SeedHostBoundaryError::DeploymentIdentity(err)),
                    ));
                }
            }
            ServiceDeduplicationIdentity::HostResource { .. } => {}
        }
    }

    let child_key = payload
        .stage_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: SEED_HOST_DEDUP_CUSTOMIZATION,
            issued_at_unix_millis: payload.stage_key.issued_at_unix_millis(),
        })
        .map_err(|err| {
            build_reclaimed_integrity_error(
                payload,
                resumed,
                SeedHostStoreRecordIntegrityKind::DeduplicationIdentityDerivationFailed,
                Some(SeedHostBoundaryError::IdempotencyPrimitive(err)),
            )
        })?;
    SeedHostDeduplicationIdentity::try_new(SeedHostDeduplicationIdentityConstructorParams {
        bytes: *child_key.stage_identity_digest(),
    })
    .map_err(|err| {
        build_reclaimed_integrity_error(
            payload,
            resumed,
            SeedHostStoreRecordIntegrityKind::DeduplicationIdentityDerivationFailed,
            Some(SeedHostBoundaryError::Declaration(err)),
        )
    })
}
