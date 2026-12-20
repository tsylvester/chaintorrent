//! Optional pre-resume committed-target probing and superseded `.tmp` staging cleanup helpers for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitReceipt};
use protocol_products::merkle_commitment::{DecodeMerkleRootParams, MerkleRootProduct};

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemOutputFormDescriptor, FilesystemStagePlanParams,
    PayloadPersistenceClass, StagingTempKeyDescriptor,
};
use crate::error::FilesystemDisposition;
use crate::port::{
    FilesystemAtomicWriteOutcome, FilesystemAtomicWriteOutcomeParams,
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemFreshInput,
    FilesystemFreshInputParams, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemMissingEntryPolicy, FilesystemOperationOutput, FilesystemOutput,
    FilesystemOutputParams, FilesystemPortCallParams, FilesystemPortCallPayload,
    FilesystemReadOutcome, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, ProvisionalBackupOutcome, StagingArtifactRole,
};

use super::interface::{
    CleanupOutcomeReturn, FilesystemReconcileDirective, FilesystemReconcileError,
    FilesystemReconcileRegisteredMember, FilesystemTargetProbeState, FilesystemTargetProbeSummary,
    ProbeOutcomeReturn, ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload,
    TargetProbeOutcome, ValidatedReconcilePlan,
};
use super::telemetry_and_framing::{
    emit_deadline_setting_event, emit_max_io_bytes_setting_event, extract_merkle_root,
};

pub(super) fn effective_prior_staging_key(
    directive: &FilesystemReconcileDirective,
    derived_prior_staging_key: &StagingTempKeyDescriptor,
) -> StagingTempKeyDescriptor {
    match directive {
        FilesystemReconcileDirective::AtomicWrite {
            optional_override_staging_key: Some(override_key),
            ..
        } => override_key.clone(),
        FilesystemReconcileDirective::EnsureDirectory
        | FilesystemReconcileDirective::AtomicWrite {
            optional_override_staging_key: None,
            ..
        }
        | FilesystemReconcileDirective::FinalizeProvisional { .. }
        | FilesystemReconcileDirective::CompensateProvisional { .. }
        | FilesystemReconcileDirective::RemoveEntry => derived_prior_staging_key.clone(),
    }
}

pub(super) async fn run_optional_target_probe(
    registered: &FilesystemReconcileRegisteredMember,
    params: &ReconcileFilesystemStageParams,
    payload: &ReconcileFilesystemStagePayload,
    validated: &ValidatedReconcilePlan,
    prior_staging_key: &StagingTempKeyDescriptor,
) -> ProbeOutcomeReturn {
    let default_probe = FilesystemTargetProbeSummary {
        probe_state: FilesystemTargetProbeState::NotProbed,
        observed_entry_kind: None,
        observed_permission: None,
        observed_byte_length: None,
        observed_merkle_root_form: None,
    };
    let (Some(probe_plan), Some(probe_output_form)) = (
        params.optional_target_probe_plan_params,
        validated.optional_probe_output_form,
    ) else {
        return Ok(TargetProbeOutcome {
            summary: default_probe,
            short_circuit_output: None,
        });
    };

    let probe_secret_form = params
        .stage_plan_params
        .expected_input_forms()
        .atomic_write_form()
        .and_then(|wf| match wf.payload_persistence() {
            PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => Some(secret_form),
            PayloadPersistenceClass::PublicOrAtRestCiphertext => None,
        });
    let probe_merkle_root = if probe_plan
        .expected_input_forms()
        .merkle_root_form()
        .is_some()
    {
        payload.optional_merkle_root.clone()
    } else {
        None
    };
    let probe_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::ReadEntry {
            missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
            optional_expected_secret_form: probe_secret_form,
        },
        target_path: payload.target_path.clone(),
        principal_permission: probe_plan
            .expected_input_forms()
            .principal_permission_form(),
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: probe_merkle_root,
    })
    .map_err(|err| FilesystemReconcileError::FilesystemPortConstruction(err.reason().clone()))?;

    let probe_output = registered
        .port
        .invoke(
            FilesystemPortCallParams {
                plan_params: probe_plan,
            },
            FilesystemPortCallPayload {
                idempotency_key: payload.stage_key,
                optional_fencing_token: None,
                optional_input_fingerprint: None,
                envelope: FilesystemInvocationEnvelope::Fresh(probe_fresh),
            },
        )
        .await
        .map_err(|probe_err| {
            if probe_err.disposition() == FilesystemDisposition::AmbiguousInFlightFailure {
                emit_deadline_setting_event(probe_plan.call_deadline_millis());
            }
            FilesystemReconcileError::TargetProbePort(Box::new(probe_err))
        })?;

    if probe_output.output_form() != probe_output_form {
        return Err(FilesystemReconcileError::EmittedFilesystemOutputMismatch {
            expected_form: Box::new(probe_output_form),
            actual_form: Box::new(probe_output.output_form()),
        });
    }

    let read_outcome = match probe_output.detail() {
        FilesystemOperationOutput::ReadEntry(outcome) => outcome,
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
            return Err(FilesystemReconcileError::EmittedFilesystemOutputMismatch {
                expected_form: Box::new(probe_output_form),
                actual_form: Box::new(probe_output.output_form()),
            });
        }
    };

    match read_outcome {
        FilesystemReadOutcome::Absent => {
            let summary = FilesystemTargetProbeSummary {
                probe_state: FilesystemTargetProbeState::ObservedAbsent,
                observed_entry_kind: None,
                observed_permission: None,
                observed_byte_length: None,
                observed_merkle_root_form: None,
            };
            let short_circuit = match payload.directive {
                FilesystemReconcileDirective::RemoveEntry => {
                    let output = FilesystemOutput::try_new(FilesystemOutputParams {
                        output_form: validated.computed_output_form,
                        target_path: payload.target_path.clone(),
                        applied_permission: payload.principal_permission,
                        detail: FilesystemOperationOutput::ScopedEntryRemoved {
                            existed_prior_to_removal: false,
                        },
                    })
                    .map_err(FilesystemReconcileError::FilesystemPortConstruction)?;
                    Some(output)
                }
                FilesystemReconcileDirective::EnsureDirectory
                | FilesystemReconcileDirective::AtomicWrite { .. }
                | FilesystemReconcileDirective::FinalizeProvisional { .. }
                | FilesystemReconcileDirective::CompensateProvisional { .. } => None,
            };
            Ok(TargetProbeOutcome {
                summary,
                short_circuit_output: short_circuit,
            })
        }
        FilesystemReadOutcome::Present(entry) => {
            let summary = FilesystemTargetProbeSummary {
                probe_state: FilesystemTargetProbeState::ObservedPresent,
                observed_entry_kind: Some(entry.entry_kind()),
                observed_permission: Some(entry.observed_permission()),
                observed_byte_length: Some(entry.byte_length()),
                observed_merkle_root_form: entry
                    .optional_verified_merkle_root()
                    .map(MerkleRootProduct::form),
            };
            match &payload.directive {
                FilesystemReconcileDirective::EnsureDirectory => {
                    if entry.entry_kind() != FilesystemEntryKind::Directory
                        || entry.observed_permission() != payload.principal_permission
                    {
                        return Err(FilesystemReconcileError::TargetStateConflict {
                            holder_scope: params.stage_plan_params.holder_scope(),
                            operation_kind: params.stage_plan_params.operation_kind(),
                        });
                    }
                    Ok(TargetProbeOutcome {
                        summary,
                        short_circuit_output: None,
                    })
                }
                FilesystemReconcileDirective::AtomicWrite {
                    replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                    settled_output_custody,
                    optional_expected_byte_length,
                    ..
                } => {
                    if entry.byte_length() > params.stage_plan_params.max_io_bytes() {
                        emit_max_io_bytes_setting_event(
                            entry.byte_length(),
                            params.stage_plan_params.max_io_bytes(),
                        );
                        return Err(FilesystemReconcileError::TargetStateConflict {
                            holder_scope: params.stage_plan_params.holder_scope(),
                            operation_kind: params.stage_plan_params.operation_kind(),
                        });
                    }
                    let expected_len_ok = optional_expected_byte_length
                        .is_none_or(|expected| entry.byte_length() == expected);
                    let merkle_ok = match (
                        payload.optional_merkle_root.as_ref(),
                        entry.optional_verified_merkle_root(),
                    ) {
                        (None, None) => true,
                        (Some(expected_mp), Some(observed_mp)) => {
                            if expected_mp.form() != observed_mp.form() {
                                false
                            } else {
                                let exp_dec = expected_mp
                                    .decode_receipt(DecodeMerkleRootParams {
                                        accepted_form: expected_mp.form(),
                                    })
                                    .map_err(FilesystemReconcileError::MerkleCommitmentReceipt)?;
                                let obs_dec = observed_mp
                                    .decode_receipt(DecodeMerkleRootParams {
                                        accepted_form: observed_mp.form(),
                                    })
                                    .map_err(FilesystemReconcileError::MerkleCommitmentReceipt)?;
                                extract_merkle_root(&exp_dec.view)
                                    == extract_merkle_root(&obs_dec.view)
                            }
                        }
                        (Some(_), None) | (None, Some(_)) => false,
                    };
                    if entry.entry_kind() != FilesystemEntryKind::RegularFile
                        || entry.observed_permission() != payload.principal_permission
                        || !expected_len_ok
                        || !merkle_ok
                    {
                        return Err(FilesystemReconcileError::TargetStateConflict {
                            holder_scope: params.stage_plan_params.holder_scope(),
                            operation_kind: params.stage_plan_params.operation_kind(),
                        });
                    }
                    let optional_single_use_commit_receipt =
                        if settled_output_custody.is_single_use() {
                            params
                                .stage_plan_params
                                .expected_input_forms()
                                .single_use_input_form()
                                .map(|form_descriptor| SingleUseCommitReceipt {
                                    form_descriptor,
                                    commit_mode: SingleUseCommitMode::DurableStoreCustody,
                                })
                        } else {
                            None
                        };
                    let write_outcome =
                        FilesystemAtomicWriteOutcome::try_new(FilesystemAtomicWriteOutcomeParams {
                            staging_key: prior_staging_key.clone(),
                            committed_byte_length: entry.byte_length(),
                            settlement_kind:
                                FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched,
                            provisional_backup_state: ProvisionalBackupOutcome::NotApplicable,
                            settled_output_custody: *settled_output_custody,
                            optional_verified_merkle_root: entry
                                .optional_verified_merkle_root()
                                .cloned(),
                            optional_single_use_commit_receipt,
                        })
                        .map_err(FilesystemReconcileError::FilesystemPortConstruction)?;
                    let output = FilesystemOutput::try_new(FilesystemOutputParams {
                        output_form: validated.computed_output_form,
                        target_path: payload.target_path.clone(),
                        applied_permission: payload.principal_permission,
                        detail: FilesystemOperationOutput::AtomicWriteCommitted(write_outcome),
                    })
                    .map_err(FilesystemReconcileError::FilesystemPortConstruction)?;
                    Ok(TargetProbeOutcome {
                        summary,
                        short_circuit_output: Some(output),
                    })
                }
                FilesystemReconcileDirective::AtomicWrite {
                    replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                    ..
                }
                | FilesystemReconcileDirective::FinalizeProvisional { .. }
                | FilesystemReconcileDirective::CompensateProvisional { .. }
                | FilesystemReconcileDirective::RemoveEntry => Ok(TargetProbeOutcome {
                    summary,
                    short_circuit_output: None,
                }),
            }
        }
    }
}

pub(super) async fn run_optional_staging_cleanup(
    registered: &FilesystemReconcileRegisteredMember,
    cleanup_plan: Option<FilesystemStagePlanParams>,
    payload: &ReconcileFilesystemStagePayload,
    active_fencing_token: FencingToken,
    prior_staging_key: &StagingTempKeyDescriptor,
) -> CleanupOutcomeReturn {
    let Some(cleanup_plan) = cleanup_plan else {
        return Ok(false);
    };
    let staging_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::SameVolumeStagingTemp {
            holder_scope: cleanup_plan.holder_scope(),
            scope_kind: payload.stage_key.scope_kind(),
            staging_key: prior_staging_key.clone(),
            artifact_role: StagingArtifactRole::StagingTemp,
        },
    })
    .map_err(FilesystemReconcileError::FilesystemPortConstruction)?;
    let cleanup_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: FilesystemFreshOperationDirective::RemoveEntry,
        target_path: staging_target,
        principal_permission: cleanup_plan
            .expected_input_forms()
            .principal_permission_form(),
        optional_write_payload: None,
        optional_single_use_token: None,
        optional_merkle_root: None,
    })
    .map_err(|err| FilesystemReconcileError::FilesystemPortConstruction(err.reason().clone()))?;

    let cleanup_output = registered
        .port
        .invoke(
            FilesystemPortCallParams {
                plan_params: cleanup_plan,
            },
            FilesystemPortCallPayload {
                idempotency_key: payload.stage_key,
                optional_fencing_token: Some(active_fencing_token),
                optional_input_fingerprint: None,
                envelope: FilesystemInvocationEnvelope::Fresh(cleanup_fresh),
            },
        )
        .await
        .map_err(|cleanup_err| {
            if cleanup_err.disposition() == FilesystemDisposition::AmbiguousInFlightFailure {
                emit_deadline_setting_event(cleanup_plan.call_deadline_millis());
            }
            FilesystemReconcileError::SupersededStagingCleanupPort(Box::new(cleanup_err))
        })?;

    let removed = match cleanup_output.detail() {
        FilesystemOperationOutput::ScopedEntryRemoved {
            existed_prior_to_removal,
        } => *existed_prior_to_removal,
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::ReadEntry(_)
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. } => {
            let expected_cleanup_form =
                FilesystemOutputFormDescriptor::from_admitted_stage(&cleanup_plan);
            return Err(FilesystemReconcileError::EmittedFilesystemOutputMismatch {
                expected_form: Box::new(expected_cleanup_form),
                actual_form: Box::new(cleanup_output.output_form()),
            });
        }
    };
    Ok(removed)
}
