//! Unit tests covering `ResumeByKey` atomic-write promotion/convergence, provisional finalization/compensation, scoped entry removal, and IO failure confinement for [`super`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemEffectDeclaration, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemInputSlotForms, FilesystemInputSlotFormsParams, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParams,
    FilesystemStagePlanParamsConstructorParams, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor, StagingTempKeyParams,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port::{
    CompensableRollbackMode, FilesystemAtomicWriteSettlement, FilesystemFreshInput,
    FilesystemFreshInputParams, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemOperationOutput, FilesystemPortCallParams, FilesystemPortCallPayload,
    FilesystemResumeInput, FilesystemResumeInputParams, FilesystemResumeOperationDirective,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams, IFilesystemPort,
    StagingArtifactRole,
};
use filesystem_port::port_substitute::{
    IFilesystemPortContractFixtureController, SeedContractStagingArtifactParams,
    SeedContractStagingArtifactPayload,
};

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase, OsIoFailureKind};

use super::fs_path::map_io_error;
use super::test::{
    ExpectedOsErrorParams, TempTestDir, assert_whole_os_pre_custody_error, make_adapter_in,
    make_named_path, make_resumable_finality, make_stage_key, run_current_thread,
};
use super::{OsFilesystemContractFixtureController, OsFilesystemContractFixtureControllerParams};

fn make_compensable_finality() -> FilesystemFinalityDeclaration {
    let wiring = CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
        finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
        finalizer_action: CompensableActionKind::RetireProvisionalBackup,
        compensation_scope: IdempotencyScopeKind::SagaCompensation,
        compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
    })
    .expect("compensable wiring valid");
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Compensable,
        compensable_wiring: Some(wiring),
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .expect("compensable finality valid")
}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-ATOMIC-WRITE-RESUME-BY-KEY-PROMOTE-OR-CONVERGE@v2, BRANCH-INVOKE-FINALIZE-PROVISIONAL-WRITE@v2, BRANCH-INVOKE-COMPENSATE-PROVISIONAL-WRITE@v2, BRANCH-INVOKE-REMOVE-SCOPED-ENTRY@v2, BRANCH-INVOKE-ATOMIC-WRITE-IO-OR-CROSS-VOLUME-FAILURE@v2
/// Contract: ResumeByKey promotes verified .tmp, converges on committed targets, and refuses missing .tmp; FinalizeProvisionalWrite and CompensateProvisionalWrite retire or restore .bak cleanly; RemoveScopedEntry deletes files/empty dirs and refuses non-empty dirs with DirectoryNotEmpty; adapter map_io_error maps AtomicRename CrossesDevices onto CrossVolumeStagingMove and confines other phases to IoOperation.
/// Arrange: ConfigurationStore OsFilesystemAdapter with seeded .tmp artifacts, ProvisionalBackupSwap writes, and a nested non-empty directory.
/// Act: test ResumeByKey missing/promote/converge, provisional write + compensate + finalize, non-empty vs empty dir removal, and map_io_error across AtomicRename and StagingWrite CrossesDevices.
/// Assert: every operation matches its exact settlement, backup, rollback, and removal contract, whole outer and member errors match on missing .tmp and non-empty directory removal, and map_io_error produces CrossVolumeStagingMove on AtomicRename and IoOperation on StagingWrite.
#[test]
fn resume_provisional_lifecycle_removal_and_io_confinement() {
    // Arrange
    let temp = TempTestDir::new("lifecycle-ops");
    let adapter = make_adapter_in(
        temp.child("cfg"),
        FilesystemHolderScope::ConfigurationStore,
        4_096,
        5_000,
    );
    let ctrl = OsFilesystemContractFixtureController::from_adapter(
        OsFilesystemContractFixtureControllerParams {
            adapter: adapter.clone(),
        },
    );
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 16,
    };
    let swap_wf = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: 4_096,
    })
    .expect("swap write form valid");
    let swap_plan =
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            expected_input_forms: FilesystemInputSlotForms::try_new(
                FilesystemInputSlotFormsParams {
                    target_path_form: path_form,
                    principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
                    atomic_write_form: Some(swap_wf),
                    single_use_input_form: None,
                    merkle_root_form: None,
                },
            )
            .expect("swap slots valid"),
            effect_declaration: FilesystemEffectDeclaration::Irreversible(
                make_compensable_finality(),
            ),
            admits_crash_repetition: false,
            max_io_bytes: 4_096,
            call_deadline_millis: 3_000,
        })
        .expect("swap plan valid");
    let base_slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .expect("base slots valid");
    let dir_slots = FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
        target_path_form: path_form,
        principal_permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        atomic_write_form: None,
        single_use_input_form: None,
        merkle_root_form: None,
    })
    .expect("dir slots valid");
    let make_op_plan = |op: FilesystemOperationKind, slots: FilesystemInputSlotForms| {
        FilesystemStagePlanParams::try_new(FilesystemStagePlanParamsConstructorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: op,
            expected_input_forms: slots,
            effect_declaration: FilesystemEffectDeclaration::Irreversible(
                make_resumable_finality(),
            ),
            admits_crash_repetition: true,
            max_io_bytes: 0,
            call_deadline_millis: 3_000,
        })
        .expect("op plan valid")
    };
    let fin_plan = make_op_plan(
        FilesystemOperationKind::FinalizeProvisionalWrite,
        base_slots,
    );
    let comp_plan = make_op_plan(
        FilesystemOperationKind::CompensateProvisionalWrite,
        base_slots,
    );
    let rem_file_plan = make_op_plan(FilesystemOperationKind::RemoveScopedEntry, base_slots);
    let rem_dir_plan = make_op_plan(FilesystemOperationKind::RemoveScopedEntry, dir_slots);

    let resume_target = make_named_path(
        FilesystemHolderScope::ConfigurationStore,
        16,
        "resumed/item.bin",
    );
    let resume_dir = make_named_path(FilesystemHolderScope::ConfigurationStore, 16, "resumed");
    let stage_key = make_stage_key(IdempotencyScopeKind::StageExecution, 50);
    let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
        idempotency_key: &stage_key,
        fencing_token: FencingToken::initial(),
    })
    .expect("staging key valid");

    // Act
    let (missing_res_err, promoted, converged, comp_out, fin_out, nonempty_err, rem_file, rem_dir) =
        run_current_thread(async {
            let make_resume = |exp_len: u64| FilesystemPortCallPayload {
                idempotency_key: stage_key,
                optional_fencing_token: Some(FencingToken::initial()),
                optional_input_fingerprint: None,
                envelope: FilesystemInvocationEnvelope::ResumeByKey(
                    FilesystemResumeInput::try_new(FilesystemResumeInputParams {
                        directive: FilesystemResumeOperationDirective::AtomicWrite {
                            prior_staging_key: staging_key.clone(),
                            replacement_policy:
                                AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                            settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                            optional_expected_byte_length: Some(exp_len),
                        },
                        target_path: resume_target.clone(),
                        principal_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                        optional_merkle_root: None,
                    })
                    .expect("resume input valid"),
                ),
            };
            let m_err = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: swap_plan,
                    },
                    make_resume(12),
                )
                .await
                .expect_err("missing tmp and target must fail");
            ctrl.seed_staging_artifact(
                SeedContractStagingArtifactParams {
                    staging_key: staging_key.clone(),
                    artifact_role: StagingArtifactRole::StagingTemp,
                    applied_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
                },
                SeedContractStagingArtifactPayload {
                    content: FilesystemWriteContent::PublicOrAtRestCiphertext(
                        b"staged-bytes".to_vec(),
                    ),
                    optional_merkle_root: None,
                },
            )
            .await
            .expect("seed tmp succeeds");
            let p_out = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: swap_plan,
                    },
                    make_resume(12),
                )
                .await
                .expect("resume promote succeeds");
            let c_out = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: swap_plan,
                    },
                    make_resume(12),
                )
                .await
                .expect("resume converge succeeds");

            let w2 = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: swap_plan,
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 51),
                        optional_fencing_token: Some(FencingToken::initial()),
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::AtomicWrite,
                                target_path: resume_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: Some(
                                    FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                                        write_form: swap_wf,
                                        content: FilesystemWriteContent::PublicOrAtRestCiphertext(
                                            b"replacement".to_vec(),
                                        ),
                                    })
                                    .expect("wp valid"),
                                ),
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("fresh valid"),
                        ),
                    },
                )
                .await
                .expect("second swap write succeeds");
            let w2_key = match w2.detail() {
                FilesystemOperationOutput::AtomicWriteCommitted(o) => o.staging_key().clone(),
                FilesystemOperationOutput::DirectoryEnsured { .. }
                | FilesystemOperationOutput::ReadEntry(_)
                | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
                | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
                | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {
                    unreachable!("AtomicTempThenRenameWrite returns AtomicWriteCommitted")
                }
            };
            let comp = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: comp_plan,
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::SagaCompensation, 52),
                        optional_fencing_token: Some(FencingToken::initial()),
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive:
                                    FilesystemFreshOperationDirective::CompensateProvisional {
                                        provisional_staging_key: w2_key.clone(),
                                        rollback_mode:
                                            CompensableRollbackMode::RestoreProvisionalBackup,
                                    },
                                target_path: resume_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("comp fresh valid"),
                        ),
                    },
                )
                .await
                .expect("compensate restore succeeds");
            let fin = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: fin_plan,
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::SagaFinalizer, 53),
                        optional_fencing_token: Some(FencingToken::initial()),
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::FinalizeProvisional {
                                    provisional_staging_key: w2_key,
                                },
                                target_path: resume_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("fin fresh valid"),
                        ),
                    },
                )
                .await
                .expect("finalize idempotent replay succeeds");

            let ne_err = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: rem_dir_plan,
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 54),
                        optional_fencing_token: Some(FencingToken::initial()),
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::RemoveEntry,
                                target_path: resume_dir.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::DirectoryExclusive,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("rem dir valid"),
                        ),
                    },
                )
                .await
                .expect_err("non-empty dir removal must fail");
            let rf = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: rem_file_plan,
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 55),
                        optional_fencing_token: Some(FencingToken::initial()),
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::RemoveEntry,
                                target_path: resume_target.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("rem file valid"),
                        ),
                    },
                )
                .await
                .expect("file removal succeeds");
            let rd = adapter
                .invoke(
                    FilesystemPortCallParams {
                        plan_params: rem_dir_plan,
                    },
                    FilesystemPortCallPayload {
                        idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 56),
                        optional_fencing_token: Some(FencingToken::initial()),
                        optional_input_fingerprint: None,
                        envelope: FilesystemInvocationEnvelope::Fresh(
                            FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                                directive: FilesystemFreshOperationDirective::RemoveEntry,
                                target_path: resume_dir.clone(),
                                principal_permission:
                                    PrincipalPermissionFormDescriptor::DirectoryExclusive,
                                optional_write_payload: None,
                                optional_single_use_token: None,
                                optional_merkle_root: None,
                            })
                            .expect("rem empty dir valid"),
                        ),
                    },
                )
                .await
                .expect("empty dir removal succeeds");
            (m_err, p_out, c_out, comp, fin, ne_err, rf, rd)
        });

    let cross_dev_io = std::io::Error::new(std::io::ErrorKind::CrossesDevices, "/secret/path");
    let cross_volume_detail = map_io_error(OsFilesystemPhase::AtomicRename, &cross_dev_io);
    let non_rename_detail = map_io_error(OsFilesystemPhase::StagingWrite, &cross_dev_io);

    // Assert
    assert_whole_os_pre_custody_error(
        &missing_res_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::MissingStagingArtifact {
                artifact_role: StagingArtifactRole::StagingTemp,
            },
            optional_target_path: Some(&resume_target),
            optional_idempotency_key: Some(stage_key),
            optional_fencing_token: Some(FencingToken::initial()),
            optional_recovered_inputs: None,
        },
    );
    assert!(matches!(
        promoted.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(o)
            if o.settlement_kind() == FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume
    ));
    assert!(matches!(
        converged.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(o)
            if o.settlement_kind() == FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched
    ));
    assert!(matches!(
        comp_out.detail(),
        FilesystemOperationOutput::ProvisionalWriteCompensated {
            rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
            restored_or_removed: true,
            ..
        }
    ));
    assert!(matches!(
        fin_out.detail(),
        FilesystemOperationOutput::ProvisionalWriteFinalized {
            retired_backup_file: false,
            ..
        }
    ));
    assert_whole_os_pre_custody_error(
        &nonempty_err,
        ExpectedOsErrorParams {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            detail: OsFilesystemFailureDetail::IoOperation {
                phase: OsFilesystemPhase::EntryRemoval,
                io_kind: OsIoFailureKind::DirectoryNotEmpty,
                optional_raw_os_error: None,
            },
            optional_target_path: Some(&resume_dir),
            optional_idempotency_key: Some(make_stage_key(
                IdempotencyScopeKind::StageExecution,
                54,
            )),
            optional_fencing_token: Some(FencingToken::initial()),
            optional_recovered_inputs: None,
        },
    );
    assert!(matches!(
        rem_file.detail(),
        FilesystemOperationOutput::ScopedEntryRemoved {
            existed_prior_to_removal: true,
        }
    ));
    assert!(matches!(
        rem_dir.detail(),
        FilesystemOperationOutput::ScopedEntryRemoved {
            existed_prior_to_removal: true,
        }
    ));
    assert_eq!(
        cross_volume_detail,
        OsFilesystemFailureDetail::CrossVolumeStagingMove {
            phase: OsFilesystemPhase::AtomicRename,
        }
    );
    assert_eq!(
        non_rename_detail,
        OsFilesystemFailureDetail::IoOperation {
            phase: OsFilesystemPhase::StagingWrite,
            io_kind: OsIoFailureKind::CrossesDevices,
            optional_raw_os_error: None,
        }
    );
} // resume_provisional_lifecycle_removal_and_io_confinement
