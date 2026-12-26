//! Out-of-band `#[ignore]` live local-disk `redb` port-contract and reopen verification for [`super`].

use std::path::PathBuf;
use std::sync::Arc;

use filesystem_port::declaration::{
    FilesystemOutputFormDescriptor, PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemError, FilesystemErrorCause, FilesystemErrorConstructorParams,
    FilesystemRefusalDetail, FilesystemStageErrorContext,
    FilesystemStageErrorContextConstructorParams,
};
use filesystem_port::port::{
    FilesystemAtomicWriteOutcome, FilesystemAtomicWriteOutcomeParams,
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemOperationOutput,
    FilesystemOutput, FilesystemOutputParams, FilesystemPortCallFuture, FilesystemPortCallParams,
    FilesystemPortCallPayload, FilesystemReadContent, FilesystemReadEntry,
    FilesystemReadEntryParams, FilesystemReadOutcome, FilesystemTargetPathSpec,
    FilesystemWriteContent, IFilesystemPort, ProvisionalBackupOutcome, StagingArtifactRole,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortContractRunnerDeps, IdempotencyStorePortContractRunnerParams,
    IdempotencyStorePortContractRunnerPayload, run_idempotency_store_port_contract,
};

use super::test_contracts::RedbSubstituteContractFactory;
use super::test_harness::TEST_INITIAL_WALL_MILLIS;

/// Minimal test-only local-directory `IFilesystemPort` used strictly by the `#[ignore]` out-of-band live verification test.
pub(super) struct TempDirFilesystemPort {
    pub(super) root: PathBuf,
}

impl TempDirFilesystemPort {
    fn resolve_target(&self, spec: &FilesystemTargetPathSpec) -> PathBuf {
        match spec {
            FilesystemTargetPathSpec::RootDirectory { .. } => self.root.clone(),
            FilesystemTargetPathSpec::NamedRelativeEntry { relative_path, .. } => {
                let mut path = self.root.clone();
                for seg in relative_path.segments() {
                    path.push(seg);
                }
                path
            }
            FilesystemTargetPathSpec::SameVolumeStagingTemp {
                staging_key,
                artifact_role,
                ..
            } => {
                let name = match artifact_role {
                    StagingArtifactRole::StagingTemp => staging_key.staging_temp_file_name(),
                    StagingArtifactRole::ProvisionalBackup => {
                        staging_key.provisional_backup_file_name()
                    }
                };
                self.root.join("tmp").join(name)
            }
            FilesystemTargetPathSpec::IdentityPartitioned { .. }
            | FilesystemTargetPathSpec::ContentAddressedMerkle { .. } => self.root.clone(),
        }
    }
}

impl IFilesystemPort for TempDirFilesystemPort {
    fn invoke<'a>(
        &'a self,
        params: FilesystemPortCallParams,
        payload: FilesystemPortCallPayload,
    ) -> FilesystemPortCallFuture<'a> {
        let output_form = FilesystemOutputFormDescriptor::from_admitted_stage(&params.plan_params);
        let op = params.plan_params.operation_kind();
        let holder_scope = params.plan_params.holder_scope();
        Box::pin(async move {
            let FilesystemInvocationEnvelope::Fresh(fresh) = payload.envelope else {
                panic!("live test port expects Fresh envelope");
            };
            let parts = fresh.into_parts();
            let resolved = self.resolve_target(parts.target_path.spec());
            let detail = match parts.directive {
                FilesystemFreshOperationDirective::EnsureDirectory => {
                    let existed = resolved.exists();
                    std::fs::create_dir_all(&resolved).expect("create dir");
                    let staging = matches!(
                        parts.target_path.spec(),
                        FilesystemTargetPathSpec::RootDirectory {
                            includes_same_volume_staging_dir: true,
                            ..
                        }
                    );
                    if staging {
                        std::fs::create_dir_all(self.root.join("tmp")).expect("create tmp dir");
                    }
                    FilesystemOperationOutput::DirectoryEnsured {
                        created_directory: !existed,
                        staging_directory_ensured: staging,
                    }
                }
                FilesystemFreshOperationDirective::ReadEntry {
                    missing_entry_policy,
                    ..
                } => {
                    if !resolved.exists() {
                        assert_eq!(
                            missing_entry_policy,
                            FilesystemMissingEntryPolicy::ReportAbsent
                        );
                        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
                    } else {
                        let bytes = std::fs::read(&resolved).expect("read committed file");
                        let len = u64::try_from(bytes.len()).expect("len fits u64");
                        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(
                            FilesystemReadEntry::try_new(FilesystemReadEntryParams {
                                entry_kind: FilesystemEntryKind::RegularFile,
                                observed_permission:
                                    PrincipalPermissionFormDescriptor::FileReadWrite,
                                byte_length: len,
                                content: FilesystemReadContent::PublicOrAtRestCiphertext(bytes),
                                optional_verified_merkle_root: None,
                            })
                            .expect("read entry valid"),
                        ))
                    }
                }
                FilesystemFreshOperationDirective::AtomicWrite => {
                    let staging_key =
                        filesystem_port::declaration::StagingTempKeyDescriptor::from_lease_grant(
                            filesystem_port::declaration::StagingTempKeyParams {
                                idempotency_key: &payload.idempotency_key,
                                fencing_token: payload
                                    .optional_fencing_token
                                    .expect("write carries fencing token"),
                            },
                        )
                        .expect("staging key valid");
                    let write_payload = parts.optional_write_payload.expect("write payload");
                    let FilesystemWriteContent::PublicOrAtRestCiphertext(bytes) =
                        write_payload.content()
                    else {
                        panic!("expected public/ciphertext bytes");
                    };
                    if let Some(parent) = resolved.parent() {
                        std::fs::create_dir_all(parent).expect("create parent");
                    }
                    let tmp_dir = self.root.join("tmp");
                    std::fs::create_dir_all(&tmp_dir).expect("create tmp");
                    let tmp_file = tmp_dir.join(staging_key.staging_temp_file_name());
                    let bak_file = tmp_dir.join(staging_key.provisional_backup_file_name());
                    std::fs::write(&tmp_file, bytes).expect("write tmp");
                    let backup_state = if resolved.exists() {
                        let _ = std::fs::copy(&resolved, &bak_file).expect("copy bak");
                        ProvisionalBackupOutcome::BackedUpPriorTarget
                    } else {
                        ProvisionalBackupOutcome::NoPriorTargetExisted
                    };
                    if resolved.exists() {
                        let _ = std::fs::remove_file(&resolved);
                    }
                    std::fs::rename(&tmp_file, &resolved).expect("rename tmp to target");
                    FilesystemOperationOutput::AtomicWriteCommitted(
                        FilesystemAtomicWriteOutcome::try_new(FilesystemAtomicWriteOutcomeParams {
                            staging_key,
                            committed_byte_length: u64::try_from(bytes.len()).expect("len u64"),
                            settlement_kind: FilesystemAtomicWriteSettlement::StagedAndRenamed,
                            provisional_backup_state: backup_state,
                            settled_output_custody: write_payload
                                .write_form()
                                .settled_output_custody(),
                            optional_verified_merkle_root: None,
                            optional_single_use_commit_receipt: None,
                        })
                        .expect("atomic outcome valid"),
                    )
                }
                FilesystemFreshOperationDirective::RemoveEntry => {
                    let existed = resolved.exists();
                    if existed {
                        std::fs::remove_file(&resolved).expect("remove file");
                    }
                    FilesystemOperationOutput::ScopedEntryRemoved {
                        existed_prior_to_removal: existed,
                    }
                }
                FilesystemFreshOperationDirective::FinalizeProvisional { .. }
                | FilesystemFreshOperationDirective::CompensateProvisional { .. } => {
                    let ctx = FilesystemStageErrorContext::try_new(
                        FilesystemStageErrorContextConstructorParams {
                            holder_scope,
                            operation_kind: op,
                            optional_member_identifier: None,
                            optional_idempotency_key: Some(payload.idempotency_key),
                            optional_fencing_token: payload.optional_fencing_token,
                            optional_principal_id: None,
                            optional_merkle_root: None,
                        },
                    )
                    .expect("ctx valid");
                    return Err(FilesystemError::try_new(FilesystemErrorConstructorParams {
                        disposition: FilesystemDisposition::ValueRefusal,
                        stage_context: ctx,
                        cause: FilesystemErrorCause::RefusalDetail(
                            FilesystemRefusalDetail::UnselectedIdentifier {
                                identifier: filesystem_port::declaration::FilesystemIdentifier::Os,
                            },
                        ),
                        optional_recovered_inputs: None,
                    })
                    .expect("fs error valid"));
                }
            };
            Ok(FilesystemOutput::try_new(FilesystemOutputParams {
                output_form,
                target_path: parts.target_path,
                applied_permission: parts.principal_permission,
                detail,
            })
            .expect("fs output valid"))
        })
    }
}

struct TempDirCleanupGuard(PathBuf);

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Covers: XA-03@v2, CR-07@v3, XA-10@v3
/// Contract: out-of-band live verification runs all ten port-contract checks and a real on-disk `redb` reopen cycle against a temporary local directory outside package checks.
/// Arrange: a unique temporary directory under std::env::temp_dir() wired into RedbSubstituteContractFactory::live with an RAII cleanup guard.
/// Act: execute run_idempotency_store_port_contract over real local disk files.
/// Assert: all 10 port contract checks pass against on-disk `stores/<namespace>.redb` files and the temporary directory cleans up on drop.
#[test]
#[ignore = "out-of-band live local-disk redb verification run outside package checks"]
fn live_local_disk_redb_port_contract_and_reopen_verification() {
    // Arrange
    let root = std::env::temp_dir().join(format!(
        "ct_redb_live_verify_{}_{}",
        std::process::id(),
        TEST_INITIAL_WALL_MILLIS
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create live temp root");
    let _cleanup_guard = TempDirCleanupGuard(root.clone());
    let factory = Arc::new(RedbSubstituteContractFactory::live(root));

    // Act
    let report = run_idempotency_store_port_contract(
        &IdempotencyStorePortContractRunnerDeps {
            subject_factory: factory,
        },
        IdempotencyStorePortContractRunnerParams {
            seed: [0x99_u8; 32],
            generated_cases_per_operation: 1,
            initial_unix_millis: TEST_INITIAL_WALL_MILLIS,
        },
        IdempotencyStorePortContractRunnerPayload,
    )
    .expect("live local-disk port contract must pass");

    // Assert
    assert_eq!(report.member_identifier, IdempotencyStoreIdentifier::Redb);
    assert_eq!(report.verified_check_count, 10);
}
