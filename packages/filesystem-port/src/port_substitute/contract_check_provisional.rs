//! Port-contract check 7 (`ProvisionalBackupSwapFinalizationAndRollback`) for [`super::run_filesystem_port_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemEffectDeclaration,
    FilesystemHolderScope, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use crate::port::{
    CompensableRollbackMode, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemOperationOutput, FilesystemPortCallPayload, FilesystemReadContent,
    FilesystemReadOutcome, FilesystemWriteContent, FilesystemWritePayload,
    FilesystemWritePayloadParams, ProvisionalBackupOutcome, StagingArtifactRole,
};

use super::contract_helpers::{
    call_subject_ok, contract_compensable_finality, contract_fencing_token, contract_named_path,
    contract_resumable_finality, contract_stage_key, prepare_checked_subject,
};
use super::interface::{
    ContractStagingArtifactObservation, FilesystemPortContractCheck,
    FilesystemPortContractRunnerDeps, FilesystemPortContractRunnerParams,
    FilesystemPortContractViolation, InspectContractStagingArtifactParams,
    InspectContractStagingArtifactPayload,
};
use super::interface_contract::{InternalContractCheckReturn, InternalContractSetupReturn};

pub(super) async fn check_provisional_backup_swap_finalization_and_rollback(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
) -> InternalContractCheckReturn {
    let check = FilesystemPortContractCheck::ProvisionalBackupSwapFinalizationAndRollback;
    let resumable = contract_resumable_finality()?;
    let compensable = contract_compensable_finality()?;
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 2,
    };
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 1_024,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: params.identifier,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::FinalizeProvisionalWrite,
            FilesystemOperationKind::CompensateProvisionalWrite,
        ]),
        admitted_path_forms: BTreeSet::from([path_form]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([resumable, compensable]),
        max_supported_io_bytes: 2_048,
        max_supported_deadline_millis: 10_000,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let write_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: Some(write_form),
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .map_err(|_| {
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                }
            })?,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(compensable),
            admits_crash_repetition: false,
            max_io_bytes: 1_024,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            }
        })?;
    let base_slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
        },
    )?;
    let finalize_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
            expected_input_forms: base_slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
            }
        })?;
    let compensate_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::CompensateProvisionalWrite,
            expected_input_forms: base_slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(resumable),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::CompensateProvisionalWrite,
            }
        })?;
    let read_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            expected_input_forms: base_slots,
            effect_declaration: FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            },
            admits_crash_repetition: false,
            max_io_bytes: 1_024,
            call_deadline_millis: 5_000,
        })
        .map_err(|_| {
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::ReadCommittedEntry,
            }
        })?;

    let subject = prepare_checked_subject(deps, params, check, decl, 7_001).await?;
    let target = contract_named_path(
        FilesystemHolderScope::ConfigurationStore,
        2,
        "swap/config.toml",
        check,
        FilesystemOperationKind::AtomicTempThenRenameWrite,
    )?;
    let stage_key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::StageExecution,
        71,
        params.initial_unix_millis,
    )?;
    let comp_key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::SagaCompensation,
        72,
        params.initial_unix_millis,
    )?;
    let fin_key = contract_stage_key(
        params.deterministic_seed,
        IdempotencyScopeKind::SagaFinalizer,
        73,
        params.initial_unix_millis,
    )?;

    let make_write =
        |bytes: &[u8], seq: u64| -> InternalContractSetupReturn<FilesystemPortCallPayload> {
            let wp = FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                write_form,
                content: FilesystemWriteContent::PublicOrAtRestCiphertext(bytes.to_vec()),
            })
            .map_err(|_| {
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                }
            })?;
            Ok(FilesystemPortCallPayload {
                idempotency_key: stage_key,
                optional_fencing_token: Some(contract_fencing_token(seq)?),
                optional_input_fingerprint: None,
                envelope: FilesystemInvocationEnvelope::Fresh(
                    FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                        directive: FilesystemFreshOperationDirective::AtomicWrite,
                        target_path: target.clone(),
                        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                        optional_write_payload: Some(wp),
                        optional_single_use_token: None,
                        optional_merkle_root: None,
                    })
                    .map_err(|_| {
                        FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                            check,
                            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                        }
                    })?,
                ),
            })
        };

    let _ = call_subject_ok(
        &subject,
        params.identifier,
        check,
        write_plan,
        make_write(b"v1-original", 1)?,
    )
    .await?;
    let w2 = call_subject_ok(
        &subject,
        params.identifier,
        check,
        write_plan,
        make_write(b"v2-provisional", 2)?,
    )
    .await?;
    let w2_key = match w2.detail() {
        FilesystemOperationOutput::AtomicWriteCommitted(o)
            if o.provisional_backup_state() == ProvisionalBackupOutcome::BackedUpPriorTarget =>
        {
            o.staging_key().clone()
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::ReadEntry(_)
        | FilesystemOperationOutput::AtomicWriteCommitted(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
            return Err(
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                },
            );
        }
    };
    let bak_present = subject
        .fixture_controller
        .inspect_staging_artifact(
            InspectContractStagingArtifactParams {
                staging_key: w2_key.clone(),
                artifact_role: StagingArtifactRole::ProvisionalBackup,
            },
            InspectContractStagingArtifactPayload,
        )
        .await
        .map_err(|source| FilesystemPortContractViolation::FixtureControl {
            check,
            source: Box::new(source),
        })?;
    if bak_present != (ContractStagingArtifactObservation::Present { byte_length: 11 }) {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            },
        );
    }

    let _ = call_subject_ok(
        &subject,
        params.identifier,
        check,
        compensate_plan,
        FilesystemPortCallPayload {
            idempotency_key: comp_key,
            optional_fencing_token: Some(contract_fencing_token(1)?),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::CompensateProvisional {
                        provisional_staging_key: w2_key,
                        rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
                    },
                    target_path: target.clone(),
                    principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                    optional_write_payload: None,
                    optional_single_use_token: None,
                    optional_merkle_root: None,
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::CompensateProvisionalWrite,
                    }
                })?,
            ),
        },
    )
    .await?;
    let read_v1 = call_subject_ok(
        &subject,
        params.identifier,
        check,
        read_plan,
        FilesystemPortCallPayload {
            idempotency_key: stage_key,
            optional_fencing_token: None,
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    },
                    target_path: target.clone(),
                    principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                    optional_write_payload: None,
                    optional_single_use_token: None,
                    optional_merkle_root: None,
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::ReadCommittedEntry,
                    }
                })?,
            ),
        },
    )
    .await?;
    if !matches!(
        read_v1.detail(),
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(e))
            if e.content() == &FilesystemReadContent::PublicOrAtRestCiphertext(b"v1-original".to_vec())
    ) {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::CompensateProvisionalWrite,
            },
        );
    }

    let w3 = call_subject_ok(
        &subject,
        params.identifier,
        check,
        write_plan,
        make_write(b"v3-finalized", 3)?,
    )
    .await?;
    let w3_key = match w3.detail() {
        FilesystemOperationOutput::AtomicWriteCommitted(o) => o.staging_key().clone(),
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::ReadEntry(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
            return Err(
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                },
            );
        }
    };
    let _ = call_subject_ok(
        &subject,
        params.identifier,
        check,
        finalize_plan,
        FilesystemPortCallPayload {
            idempotency_key: fin_key,
            optional_fencing_token: Some(contract_fencing_token(1)?),
            optional_input_fingerprint: None,
            envelope: FilesystemInvocationEnvelope::Fresh(
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: FilesystemFreshOperationDirective::FinalizeProvisional {
                        provisional_staging_key: w3_key.clone(),
                    },
                    target_path: target,
                    principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                    optional_write_payload: None,
                    optional_single_use_token: None,
                    optional_merkle_root: None,
                })
                .map_err(|_| {
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
                    }
                })?,
            ),
        },
    )
    .await?;
    let bak_after_fin = subject
        .fixture_controller
        .inspect_staging_artifact(
            InspectContractStagingArtifactParams {
                staging_key: w3_key,
                artifact_role: StagingArtifactRole::ProvisionalBackup,
            },
            InspectContractStagingArtifactPayload,
        )
        .await
        .map_err(|source| FilesystemPortContractViolation::FixtureControl {
            check,
            source: Box::new(source),
        })?;
    if bak_after_fin != ContractStagingArtifactObservation::Absent {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::FinalizeProvisionalWrite,
            },
        );
    }

    Ok(5_u32)
}
