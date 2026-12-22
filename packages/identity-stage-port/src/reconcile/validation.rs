//! Pre-scan filter policy validation, store-output protocol verification, per-entry custody/deduplication checks, and output conformance validation for [`super`].

use std::cmp::Ordering;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, ServiceDeduplicationForm,
};
use idempotency_store_port::error::{
    DeduplicationDescriptorSummary, RecoveredSingleUseSlotSummary,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, LapsedRecordEntry, LapsedRecordFilter, LapsedRecordsListedResponse,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    IdentityStageIdentifier, IdentityStageOperationKind, IdentityStageOutput,
    IdentityStageOutputFormBundle, IdentityStagePlanParameters,
};

use super::interface::{
    IdentityStageEscalationCause, IdentityStageEscalationReason, IdentityStageReconcileError,
    IdentityStageReconcileFilterRefusal, IdentityStageReconcileOutputMismatch,
};
use super::telemetry::emit_error_outcome_event;

pub(super) type EffectiveFilterReturn =
    Result<Option<LapsedRecordFilter>, IdentityStageReconcileFilterRefusal>;

pub(super) type ValidatedStoreListReturn =
    Result<(Box<LapsedRecordsListedResponse>, u64), IdentityStageReconcileError>;

pub(super) struct EntryPolicyViolation {
    pub(super) reason: IdentityStageEscalationReason,
    pub(super) is_memory_only_custody: bool,
    pub(super) cause: IdentityStageEscalationCause,
}

pub(super) fn refuse_member_declaration_identifier_mismatch(
    expected_identifier: IdentityStageIdentifier,
    declaration_identifier: IdentityStageIdentifier,
) -> IdentityStageReconcileError {
    let error = IdentityStageReconcileError::MemberDeclarationIdentifierMismatch {
        expected_identifier,
        declaration_identifier,
    };
    emit_error_outcome_event(&error, 0_u64);
    error
}

const fn empty_lapsed_record_filter() -> LapsedRecordFilter {
    LapsedRecordFilter {
        deduplication_form: None,
        replay_keying_mode: None,
        caip2_namespace: None,
        principal_form: None,
        minimum_settlement_tier: None,
        pq_commitment_form: None,
        rotation_signer_scheme: None,
        commitment_scheme: None,
        artifact_root: None,
        custody_scope: None,
        custody_class: None,
        issuance_secret_form: None,
    }
}

pub(super) fn validate_and_assemble_effective_filter(
    plan_params: &IdentityStagePlanParameters,
    caller_filter: Option<LapsedRecordFilter>,
) -> EffectiveFilterReturn {
    let operation = plan_params.operation_kind();
    let expected_principal_form = plan_params.expected_principal_form();
    let expected_namespace = plan_params.caip2_chain_id().namespace();

    if let Some(filter) = caller_filter {
        if filter.custody_class == Some(SecretCustodyClass::MemoryOnly) {
            return Err(IdentityStageReconcileFilterRefusal::MemoryOnlyCustodyClassForbidden);
        }
        if let Some(requested_form) = filter.principal_form
            && requested_form != expected_principal_form
        {
            return Err(IdentityStageReconcileFilterRefusal::PrincipalFormConflict {
                expected_form: expected_principal_form,
                requested_form,
            });
        }
        match operation {
            IdentityStageOperationKind::RotatePqKeyCommitment => {
                if let Some(requested_namespace) = filter.caip2_namespace {
                    return Err(
                        IdentityStageReconcileFilterRefusal::KeyRotationNamespaceUnsupported {
                            requested_namespace,
                        },
                    );
                }
                if let Some(requested_scheme) = filter.rotation_signer_scheme
                    && requested_scheme != SignatureSchemeId::MlDsa87
                {
                    return Err(
                        IdentityStageReconcileFilterRefusal::NonMlDsa87RotationSignerScheme {
                            requested_scheme,
                        },
                    );
                }
                if let Some(requested_form) = filter.pq_commitment_form
                    && requested_form != PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
                {
                    return Err(
                        IdentityStageReconcileFilterRefusal::InvalidRotationPqCommitmentForm {
                            requested_form,
                        },
                    );
                }
                if let Some(requested_mode) = filter.replay_keying_mode
                    && requested_mode != ReplayKeyingModeIdentifier::RotationCounter
                {
                    return Err(
                        IdentityStageReconcileFilterRefusal::ReplayKeyingModeConflict {
                            expected_mode: ReplayKeyingModeIdentifier::RotationCounter,
                            requested_mode,
                        },
                    );
                }
                let expected_dedup_form = ServiceDeduplicationForm::KeyRotationCounter {
                    principal_form: expected_principal_form,
                    pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    signer_scheme: SignatureSchemeId::MlDsa87,
                };
                if let Some(requested_form) = filter.deduplication_form
                    && requested_form != expected_dedup_form
                {
                    return Err(
                        IdentityStageReconcileFilterRefusal::DeduplicationFormConflict {
                            expected_form: expected_dedup_form,
                            requested_form,
                        },
                    );
                }
            }
            IdentityStageOperationKind::BindIdentity
            | IdentityStageOperationKind::RegisterEnvelopeKeys
            | IdentityStageOperationKind::AdmitDevice
            | IdentityStageOperationKind::RescopeDevice
            | IdentityStageOperationKind::RevokeDevice
            | IdentityStageOperationKind::RotateAuthority => {
                if let Some(requested_namespace) = filter.caip2_namespace
                    && requested_namespace != expected_namespace
                {
                    return Err(
                        IdentityStageReconcileFilterRefusal::Caip2NamespaceConflict {
                            expected_namespace,
                            requested_namespace,
                        },
                    );
                }
                if let Some(requested_mode) = filter.replay_keying_mode
                    && requested_mode != ReplayKeyingModeIdentifier::IntentCounter
                {
                    return Err(
                        IdentityStageReconcileFilterRefusal::ReplayKeyingModeConflict {
                            expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
                            requested_mode,
                        },
                    );
                }
                let expected_dedup_form = ServiceDeduplicationForm::ChainIntentNonce {
                    principal_form: expected_principal_form,
                };
                if let Some(requested_form) = filter.deduplication_form
                    && requested_form != expected_dedup_form
                {
                    return Err(
                        IdentityStageReconcileFilterRefusal::DeduplicationFormConflict {
                            expected_form: expected_dedup_form,
                            requested_form,
                        },
                    );
                }
            }
            IdentityStageOperationKind::CoordinateQ17gPairing
            | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            | IdentityStageOperationKind::UpgradeCustodyInPlace
            | IdentityStageOperationKind::RecoverIdentity => {}
        }
    }

    match operation {
        IdentityStageOperationKind::RotatePqKeyCommitment => {
            let mut effective = caller_filter.unwrap_or_else(empty_lapsed_record_filter);
            effective.deduplication_form = Some(ServiceDeduplicationForm::KeyRotationCounter {
                principal_form: expected_principal_form,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                signer_scheme: SignatureSchemeId::MlDsa87,
            });
            effective.replay_keying_mode = Some(ReplayKeyingModeIdentifier::RotationCounter);
            effective.principal_form = Some(expected_principal_form);
            effective.pq_commitment_form =
                Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87);
            effective.rotation_signer_scheme = Some(SignatureSchemeId::MlDsa87);
            Ok(Some(effective))
        }
        IdentityStageOperationKind::BindIdentity
        | IdentityStageOperationKind::RegisterEnvelopeKeys
        | IdentityStageOperationKind::AdmitDevice
        | IdentityStageOperationKind::RescopeDevice
        | IdentityStageOperationKind::RevokeDevice
        | IdentityStageOperationKind::RotateAuthority => {
            let mut effective = caller_filter.unwrap_or_else(empty_lapsed_record_filter);
            effective.deduplication_form = Some(ServiceDeduplicationForm::ChainIntentNonce {
                principal_form: expected_principal_form,
            });
            effective.replay_keying_mode = Some(ReplayKeyingModeIdentifier::IntentCounter);
            effective.caip2_namespace = Some(expected_namespace);
            effective.principal_form = Some(expected_principal_form);
            Ok(Some(effective))
        }
        IdentityStageOperationKind::CoordinateQ17gPairing
        | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
        | IdentityStageOperationKind::UpgradeCustodyInPlace
        | IdentityStageOperationKind::RecoverIdentity => Ok(caller_filter),
    }
}

const fn store_output_operation_kind(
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

fn entry_stage_key(entry: &LapsedRecordEntry) -> StageIdempotencyKey {
    match entry {
        LapsedRecordEntry::StageLease(summary) => summary.stage_key,
        LapsedRecordEntry::SagaRun(summary) => summary.progress_record.run_key(),
    }
}

pub(super) fn validate_store_list_output(
    store_output: IdempotencyStoreOutput,
    max_records: u16,
    resume_after_key: Option<StageIdempotencyKey>,
    call_started_at_unix_millis: u64,
) -> ValidatedStoreListReturn {
    let listed = match store_output {
        IdempotencyStoreOutput::LapsedRecordsListed(listed) => listed,
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            let error = IdentityStageReconcileError::UnexpectedStoreOutputVariant {
                actual_operation: store_output_operation_kind(&other),
            };
            emit_error_outcome_event(&error, 0_u64);
            return Err(error);
        }
    };

    let duration_millis = listed
        .observed_at_unix_millis
        .saturating_sub(call_started_at_unix_millis);

    if listed.table_kind != IdempotencyRecordTableKind::StageLeasesAndOutcomes {
        let error = IdentityStageReconcileError::StoreOutputTableMismatch {
            actual_table: listed.table_kind,
        };
        emit_error_outcome_event(&error, duration_millis);
        return Err(error);
    }

    if listed.entries.len() > usize::from(max_records) {
        let error = IdentityStageReconcileError::StoreBatchLimitExceeded {
            actual_count: listed.entries.len(),
            max_records,
        };
        emit_error_outcome_event(&error, duration_millis);
        return Err(error);
    }

    let mut previous_key = resume_after_key;
    for entry in &listed.entries {
        let current_key = entry_stage_key(entry);
        if let Some(prev) = previous_key
            && current_key.cmp(&prev) != Ordering::Greater
        {
            let error = IdentityStageReconcileError::NonAscendingLapsedRecordOrder {
                previous_key: Box::new(prev),
                offending_key: Box::new(current_key),
            };
            emit_error_outcome_event(&error, duration_millis);
            return Err(error);
        }
        previous_key = Some(current_key);
    }

    Ok((listed, duration_millis))
}

pub(super) fn check_stage_lease_policy(
    plan_params: &IdentityStagePlanParameters,
    custodied_slot_summaries: &[RecoveredSingleUseSlotSummary],
    deduplication_summary: Option<DeduplicationDescriptorSummary>,
) -> Option<EntryPolicyViolation> {
    if let Some(offending_slot) = custodied_slot_summaries
        .iter()
        .find(|slot| slot.secret_custody_class == Some(SecretCustodyClass::MemoryOnly))
    {
        return Some(EntryPolicyViolation {
            reason: IdentityStageEscalationReason::MemoryOnlyCustodyViolation,
            is_memory_only_custody: true,
            cause: IdentityStageEscalationCause::MemoryOnlyCustodySlot {
                slot_index: offending_slot.slot_index,
                slot_form: offending_slot.slot_form,
            },
        });
    }

    let dedup = deduplication_summary?;
    let operation = plan_params.operation_kind();
    let expected_principal_form = plan_params.expected_principal_form();
    let expected_namespace = plan_params.caip2_chain_id().namespace();

    match operation {
        IdentityStageOperationKind::RotatePqKeyCommitment => {
            if dedup.rotation_signer_scheme != Some(SignatureSchemeId::MlDsa87)
                || dedup.pq_commitment_form
                    != Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
                || dedup.replay_keying_mode != Some(ReplayKeyingModeIdentifier::RotationCounter)
            {
                return Some(EntryPolicyViolation {
                    reason: IdentityStageEscalationReason::PqRotationAuthorityViolation,
                    is_memory_only_custody: false,
                    cause: IdentityStageEscalationCause::DeduplicationSummaryMismatch {
                        expected_principal_form,
                        actual_summary: dedup,
                    },
                });
            }
            if dedup.principal_form != Some(expected_principal_form) {
                return Some(EntryPolicyViolation {
                    reason: IdentityStageEscalationReason::DeduplicationMetadataMismatch,
                    is_memory_only_custody: false,
                    cause: IdentityStageEscalationCause::DeduplicationSummaryMismatch {
                        expected_principal_form,
                        actual_summary: dedup,
                    },
                });
            }
        }
        IdentityStageOperationKind::BindIdentity
        | IdentityStageOperationKind::RegisterEnvelopeKeys
        | IdentityStageOperationKind::AdmitDevice
        | IdentityStageOperationKind::RescopeDevice
        | IdentityStageOperationKind::RevokeDevice
        | IdentityStageOperationKind::RotateAuthority => {
            if dedup.principal_form != Some(expected_principal_form)
                || dedup.caip2_namespace != Some(expected_namespace)
                || dedup.replay_keying_mode != Some(ReplayKeyingModeIdentifier::IntentCounter)
            {
                return Some(EntryPolicyViolation {
                    reason: IdentityStageEscalationReason::DeduplicationMetadataMismatch,
                    is_memory_only_custody: false,
                    cause: IdentityStageEscalationCause::DeduplicationSummaryMismatch {
                        expected_principal_form,
                        actual_summary: dedup,
                    },
                });
            }
        }
        IdentityStageOperationKind::CoordinateQ17gPairing
        | IdentityStageOperationKind::PurgeRevokedDeviceLocalState
        | IdentityStageOperationKind::UpgradeCustodyInPlace
        | IdentityStageOperationKind::RecoverIdentity => {
            if let Some(actual_principal) = dedup.principal_form
                && actual_principal != expected_principal_form
            {
                return Some(EntryPolicyViolation {
                    reason: IdentityStageEscalationReason::DeduplicationMetadataMismatch,
                    is_memory_only_custody: false,
                    cause: IdentityStageEscalationCause::DeduplicationSummaryMismatch {
                        expected_principal_form,
                        actual_summary: dedup,
                    },
                });
            }
        }
    }

    None
}

pub(super) fn check_output_conformance(
    expected_bundle: &IdentityStageOutputFormBundle,
    output: &IdentityStageOutput,
) -> Option<IdentityStageReconcileOutputMismatch> {
    let actual_descriptor = output.form_descriptor();
    if actual_descriptor != expected_bundle.output_form() {
        return Some(IdentityStageReconcileOutputMismatch::DescriptorOperation {
            expected_output_form: expected_bundle.output_form(),
            actual_output_form: actual_descriptor,
        });
    }
    let actual_bundle = output.output_form_bundle();
    if actual_bundle.operation_kind() != expected_bundle.operation_kind()
        || actual_bundle.output_form() != expected_bundle.output_form()
    {
        return Some(IdentityStageReconcileOutputMismatch::BundleOperation {
            expected_operation: expected_bundle.operation_kind(),
            actual_bundle_operation: actual_bundle.operation_kind(),
            expected_output_form: expected_bundle.output_form(),
            actual_bundle_output_form: actual_bundle.output_form(),
        });
    }
    if actual_bundle.principal_form() != expected_bundle.principal_form() {
        return Some(IdentityStageReconcileOutputMismatch::PrincipalForm {
            expected_principal_form: expected_bundle.principal_form(),
            actual_principal_form: actual_bundle.principal_form(),
        });
    }
    None
}
