//! `test-support` [`OsFilesystemContractFixtureController`] implementation of [`IFilesystemPortContractFixtureController`] for [`super`].

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use filesystem_port::declaration::{
    FilesystemOperationKind, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PayloadPersistenceKind,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::{
    FilesystemError, FilesystemPreCustodyDisposition, FilesystemRecoveredInputs,
};
use filesystem_port::port::{
    FilesystemEntryKind, FilesystemTargetPath, FilesystemTargetPathSpec, FilesystemWriteContent,
};
use filesystem_port::port_substitute::{
    ContractStagingArtifactObservation, ContractStagingArtifactSeeded, ContractTargetCorrupted,
    CorruptContractTargetFuture, CorruptContractTargetParams, CorruptContractTargetPayload,
    FilesystemContractCorruptionKind, IFilesystemPortContractFixtureController,
    InspectContractStagingArtifactFuture, InspectContractStagingArtifactParams,
    InspectContractStagingArtifactPayload, SeedContractStagingArtifactFuture,
    SeedContractStagingArtifactParams, SeedContractStagingArtifactPayload,
};
use zeroize::Zeroizing;

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase, OsPermissionViolationKind};
use crate::settings::SAME_VOLUME_STAGING_DIR_NAME;

use super::fs_path::{map_io_error, resolve_target_path, staging_artifact_disk_path};
use super::fs_perms::{
    apply_file_permission, create_exclusive_dir_chain, make_file_writable_for_replace_or_scrub,
    open_private_write_file,
};
use super::integrity::compute_slice_integrity_digest;
use super::interface::{
    OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER, OS_FILESYSTEM_METADATA_SCHEMA_VERSION,
    OsFilesystemContractFixtureController, OsFilesystemContractFixtureControllerParams,
};
use super::metadata::{
    EntryMetadataRecord, StoredMerkleRecord, read_entry_metadata, write_entry_metadata,
};
use super::telemetry_and_errors::{
    StageContextBuildParams, build_stage_error_context, lift_os_pre_custody_error,
    package_stage_recovered_inputs,
};

impl OsFilesystemContractFixtureController {
    /// Wraps `params.adapter` into a cohesive [`OsFilesystemContractFixtureController`] sharing its confined `{holder_root}`, coordination lock, and `.adapter-meta/` ledger.
    #[must_use]
    pub fn from_adapter(params: OsFilesystemContractFixtureControllerParams) -> Self {
        Self {
            adapter: params.adapter,
        }
    }

    fn value_refusal(
        &self,
        operation_kind: FilesystemOperationKind,
        optional_target_path: Option<&FilesystemTargetPath>,
        detail: OsFilesystemFailureDetail,
        optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
    ) -> FilesystemError {
        let holder_scope = self.adapter.settings.holder_scope();
        let stage_context = build_stage_error_context(StageContextBuildParams {
            holder_scope,
            operation_kind,
            optional_member_identifier: Some(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER),
            optional_target_path,
            optional_idempotency_key: None,
            optional_fencing_token: None,
        });
        *lift_os_pre_custody_error(
            stage_context,
            holder_scope,
            operation_kind,
            FilesystemPreCustodyDisposition::ValueRefusal,
            detail,
            optional_recovered_inputs,
        )
    }
}

impl std::fmt::Debug for OsFilesystemContractFixtureControllerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsFilesystemContractFixtureControllerParams")
            .field("adapter", &self.adapter)
            .finish()
    }
}

impl std::fmt::Debug for OsFilesystemContractFixtureController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsFilesystemContractFixtureController")
            .field("adapter", &self.adapter)
            .finish()
    }
}

fn recover_optional_secret(
    optional_secret: Option<SecretWrapper>,
) -> Option<FilesystemRecoveredInputs> {
    package_stage_recovered_inputs(None, optional_secret)
}

impl IFilesystemPortContractFixtureController for OsFilesystemContractFixtureController {
    fn seed_staging_artifact<'a>(
        &'a self,
        params: SeedContractStagingArtifactParams,
        payload: SeedContractStagingArtifactPayload,
    ) -> SeedContractStagingArtifactFuture<'a> {
        let holder_scope = self.adapter.settings.holder_scope();
        let operation_kind = FilesystemOperationKind::AtomicTempThenRenameWrite;

        let extract_secret = |content: FilesystemWriteContent| match content {
            FilesystemWriteContent::CustodyProtectedSecret(secret) => Some(secret),
            FilesystemWriteContent::PublicOrAtRestCiphertext(_) => None,
        };

        if params.applied_permission.is_directory_posture()
            || !params
                .applied_permission
                .is_admitted_for_holder_scope(holder_scope)
        {
            let err = self.value_refusal(
                operation_kind,
                None,
                OsFilesystemFailureDetail::PermissionPosture {
                    permission_form: params.applied_permission,
                    violation: OsPermissionViolationKind::OverPermissiveAccessMode,
                },
                recover_optional_secret(extract_secret(payload.content)),
            );
            return Box::pin(std::future::ready(Err(err)));
        }

        let optional_merkle_record = match &payload.optional_merkle_root {
            Some(product) => match StoredMerkleRecord::from_product(product) {
                Ok(rec) => rec,
                Err(detail) => {
                    return Box::pin(std::future::ready(Err(self.value_refusal(
                        operation_kind,
                        None,
                        detail,
                        recover_optional_secret(extract_secret(payload.content)),
                    ))));
                }
            },
            None => None,
        };

        let (bytes_to_write, persistence_kind, optional_secret_form, byte_length) =
            match payload.content {
                FilesystemWriteContent::CustodyProtectedSecret(secret) => {
                    if !holder_scope.allows_custody_protected_secret_envelope() {
                        let err = self.value_refusal(
                            operation_kind,
                            None,
                            OsFilesystemFailureDetail::PermissionPosture {
                                permission_form: params.applied_permission,
                                violation: OsPermissionViolationKind::OverPermissiveAccessMode,
                            },
                            recover_optional_secret(Some(secret)),
                        );
                        return Box::pin(std::future::ready(Err(err)));
                    }
                    let borrowed = match secret.expose_for_custody() {
                        Ok(b) => b,
                        Err(sec_err) => {
                            let err = self.value_refusal(
                                operation_kind,
                                None,
                                OsFilesystemFailureDetail::SecretWrapper(sec_err),
                                recover_optional_secret(Some(secret)),
                            );
                            return Box::pin(std::future::ready(Err(err)));
                        }
                    };
                    let len_u64 = u64::try_from(borrowed.len()).unwrap_or(u64::MAX);
                    if len_u64 > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
                        let err = self.value_refusal(
                            operation_kind,
                            None,
                            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                                actual_bytes: len_u64,
                                max_io_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                            },
                            recover_optional_secret(Some(secret)),
                        );
                        return Box::pin(std::future::ready(Err(err)));
                    }
                    let form = secret.form_descriptor();
                    (
                        Zeroizing::new(borrowed.to_vec()),
                        PayloadPersistenceKind::CustodyProtectedSecret,
                        Some(form),
                        len_u64,
                    )
                }
                FilesystemWriteContent::PublicOrAtRestCiphertext(bytes) => {
                    let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    if len_u64 > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
                        let err = self.value_refusal(
                            operation_kind,
                            None,
                            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                                actual_bytes: len_u64,
                                max_io_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                            },
                            None,
                        );
                        return Box::pin(std::future::ready(Err(err)));
                    }
                    (
                        Zeroizing::new(bytes),
                        PayloadPersistenceKind::PublicOrAtRestCiphertext,
                        None,
                        len_u64,
                    )
                }
            };

        let root = self.adapter.settings.root_directory().to_path_buf();
        let lock = Arc::clone(&self.adapter.coordination_lock);

        Box::pin(async move {
            let join_res = tokio::task::spawn_blocking(move || {
                let _guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let staging_dir = [String::from(SAME_VOLUME_STAGING_DIR_NAME)];
                let _ = create_exclusive_dir_chain(
                    &root,
                    &staging_dir,
                    OsFilesystemPhase::StagingWrite,
                )?;
                let (disk_path, logical_key, _) =
                    staging_artifact_disk_path(&root, &params.staging_key, params.artifact_role);
                if disk_path.exists() {
                    make_file_writable_for_replace_or_scrub(
                        &disk_path,
                        OsFilesystemPhase::StagingWrite,
                    )?;
                }
                let digest = compute_slice_integrity_digest(&bytes_to_write)?;
                let mut file =
                    open_private_write_file(&disk_path, OsFilesystemPhase::StagingWrite)?;
                file.write_all(&bytes_to_write)
                    .and_then(|()| file.sync_all())
                    .map_err(|io_err| map_io_error(OsFilesystemPhase::StagingSync, &io_err))?;
                drop(file);
                apply_file_permission(
                    &disk_path,
                    params.applied_permission,
                    OsFilesystemPhase::StagingSync,
                )?;
                let record = EntryMetadataRecord {
                    schema_version: OS_FILESYSTEM_METADATA_SCHEMA_VERSION,
                    entry_kind: FilesystemEntryKind::RegularFile,
                    byte_length,
                    integrity_digest: digest,
                    permission_form: params.applied_permission,
                    persistence_kind,
                    optional_secret_form,
                    optional_merkle_record,
                    permission_widened: false,
                };
                write_entry_metadata(&root, &logical_key, &record, OsFilesystemPhase::StagingSync)?;
                Ok::<(), OsFilesystemFailureDetail>(())
            })
            .await;

            match join_res {
                Ok(Ok(())) => Ok(ContractStagingArtifactSeeded {
                    holder_scope,
                    byte_length,
                }),
                Ok(Err(detail)) => Err(self.value_refusal(operation_kind, None, detail, None)),
                Err(_) => Err(self.value_refusal(
                    operation_kind,
                    None,
                    OsFilesystemFailureDetail::BlockingTaskJoin {
                        phase: OsFilesystemPhase::StagingWrite,
                    },
                    None,
                )),
            }
        })
    }

    fn inspect_staging_artifact<'a>(
        &'a self,
        params: InspectContractStagingArtifactParams,
        _payload: InspectContractStagingArtifactPayload,
    ) -> InspectContractStagingArtifactFuture<'a> {
        let operation_kind = FilesystemOperationKind::ReadCommittedEntry;
        let root = self.adapter.settings.root_directory().to_path_buf();
        let lock = Arc::clone(&self.adapter.coordination_lock);

        Box::pin(async move {
            let join_res = tokio::task::spawn_blocking(move || {
                let _guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (disk_path, _, _) =
                    staging_artifact_disk_path(&root, &params.staging_key, params.artifact_role);
                match std::fs::symlink_metadata(&disk_path) {
                    Ok(meta) => Ok(ContractStagingArtifactObservation::Present {
                        byte_length: meta.len(),
                    }),
                    Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
                        Ok(ContractStagingArtifactObservation::Absent)
                    }
                    Err(io_err) => Err(map_io_error(OsFilesystemPhase::EntryRead, &io_err)),
                }
            })
            .await;

            match join_res {
                Ok(Ok(obs)) => Ok(obs),
                Ok(Err(detail)) => Err(self.value_refusal(operation_kind, None, detail, None)),
                Err(_) => Err(self.value_refusal(
                    operation_kind,
                    None,
                    OsFilesystemFailureDetail::BlockingTaskJoin {
                        phase: OsFilesystemPhase::EntryRead,
                    },
                    None,
                )),
            }
        })
    }

    fn corrupt_target_or_permission<'a>(
        &'a self,
        params: CorruptContractTargetParams,
        payload: CorruptContractTargetPayload,
    ) -> CorruptContractTargetFuture<'a> {
        let confined_scope = self.adapter.settings.holder_scope();
        let requested_scope = payload.target_path.holder_scope();
        let operation_kind = FilesystemOperationKind::ReadCommittedEntry;

        if requested_scope != confined_scope {
            let err = self.value_refusal(
                operation_kind,
                None,
                OsFilesystemFailureDetail::HolderScopeMismatch {
                    adapter_scope: confined_scope,
                    requested_scope,
                },
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        }
        if params.target_byte_length > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
            let err = self.value_refusal(
                operation_kind,
                Some(&payload.target_path),
                OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                    actual_bytes: params.target_byte_length,
                    max_io_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                },
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        }
        if matches!(
            payload.target_path.spec(),
            FilesystemTargetPathSpec::SameVolumeStagingTemp { .. }
        ) {
            let err = self.value_refusal(
                operation_kind,
                Some(&payload.target_path),
                OsFilesystemFailureDetail::UnexpectedEntryKind {
                    expected_kind: FilesystemEntryKind::RegularFile,
                    phase: OsFilesystemPhase::EntryRead,
                },
                None,
            );
            return Box::pin(std::future::ready(Err(err)));
        }

        let root = self.adapter.settings.root_directory().to_path_buf();
        let lock = Arc::clone(&self.adapter.coordination_lock);
        let target_path = payload.target_path;

        Box::pin(async move {
            let target_for_task = target_path.clone();
            let join_res = tokio::task::spawn_blocking(move || {
                let _guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let resolved = resolve_target_path(&root, &target_for_task)?;
                let meta = match std::fs::symlink_metadata(&resolved.disk_path) {
                    Ok(m) => m,
                    Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(OsFilesystemFailureDetail::MissingTargetEntry {
                            path_form_kind: resolved.path_form_kind,
                        });
                    }
                    Err(io_err) => return Err(map_io_error(OsFilesystemPhase::EntryRead, &io_err)),
                };

                match params.corruption_kind {
                    FilesystemContractCorruptionKind::TruncateOrInflateCommittedBytes => {
                        if meta.is_dir() {
                            return Err(OsFilesystemFailureDetail::UnexpectedEntryKind {
                                expected_kind: FilesystemEntryKind::RegularFile,
                                phase: OsFilesystemPhase::EntryRead,
                            });
                        }
                        let was_readonly = meta.permissions().readonly();
                        let prior_perm = read_entry_metadata(
                            &root,
                            &resolved.logical_key,
                            OsFilesystemPhase::EntryRead,
                        )?
                        .map(|r| r.permission_form);
                        make_file_writable_for_replace_or_scrub(
                            &resolved.disk_path,
                            OsFilesystemPhase::EntryRead,
                        )?;
                        let target_len_usize =
                            usize::try_from(params.target_byte_length).map_err(|_| {
                                OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                                    actual_bytes: params.target_byte_length,
                                    max_io_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                                }
                            })?;
                        let mut file = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(&resolved.disk_path)
                            .map_err(|io_err| {
                                map_io_error(OsFilesystemPhase::EntryRead, &io_err)
                            })?;
                        let mut existing_bytes = Zeroizing::new(Vec::new());
                        file.read_to_end(&mut existing_bytes).map_err(|io_err| {
                            map_io_error(OsFilesystemPhase::EntryRead, &io_err)
                        })?;
                        let mut mutated = existing_bytes.to_vec();
                        mutated.resize(target_len_usize, 0xCC_u8);
                        if mutated == *existing_bytes
                            && let Some(first) = mutated.first_mut()
                        {
                            *first ^= 0xFF_u8;
                        }
                        file.set_len(0)
                            .and_then(|()| file.seek(SeekFrom::Start(0)))
                            .and_then(|_| file.write_all(&mutated))
                            .and_then(|()| file.sync_all())
                            .map_err(|io_err| {
                                map_io_error(OsFilesystemPhase::EntryRead, &io_err)
                            })?;
                        drop(file);
                        if let Some(perm) = prior_perm {
                            apply_file_permission(
                                &resolved.disk_path,
                                perm,
                                OsFilesystemPhase::EntryRead,
                            )?;
                        } else if was_readonly {
                            apply_file_permission(
                                &resolved.disk_path,
                                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
                                OsFilesystemPhase::EntryRead,
                            )?;
                        }
                        Ok::<(), OsFilesystemFailureDetail>(())
                    }
                    FilesystemContractCorruptionKind::WidenPermissionsBeyondPrincipal => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let wide_mode = if meta.is_dir() { 0o777_u32 } else { 0o666_u32 };
                            std::fs::set_permissions(
                                &resolved.disk_path,
                                std::fs::Permissions::from_mode(wide_mode),
                            )
                            .map_err(|io_err| {
                                map_io_error(OsFilesystemPhase::PermissionVerification, &io_err)
                            })?;
                        }
                        #[cfg(not(unix))]
                        {
                            if !meta.is_dir() {
                                let mut perms = meta.permissions();
                                super::fs_perms::set_non_unix_readonly_flag(&mut perms, false);
                                std::fs::set_permissions(&resolved.disk_path, perms).map_err(
                                    |io_err| {
                                        map_io_error(
                                            OsFilesystemPhase::PermissionVerification,
                                            &io_err,
                                        )
                                    },
                                )?;
                            }
                        }
                        let mut record = read_entry_metadata(
                            &root,
                            &resolved.logical_key,
                            OsFilesystemPhase::PermissionVerification,
                        )?
                        .unwrap_or_else(|| {
                            if meta.is_dir() {
                                EntryMetadataRecord::for_directory(
                                    PrincipalPermissionFormDescriptor::DirectoryExclusive,
                                )
                            } else {
                                EntryMetadataRecord {
                                    schema_version: OS_FILESYSTEM_METADATA_SCHEMA_VERSION,
                                    entry_kind: FilesystemEntryKind::RegularFile,
                                    byte_length: meta.len(),
                                    integrity_digest: [0_u8; 64],
                                    permission_form:
                                        PrincipalPermissionFormDescriptor::FileReadWrite,
                                    persistence_kind:
                                        PayloadPersistenceKind::PublicOrAtRestCiphertext,
                                    optional_secret_form: None,
                                    optional_merkle_record: None,
                                    permission_widened: false,
                                }
                            }
                        });
                        record.permission_widened = true;
                        write_entry_metadata(
                            &root,
                            &resolved.logical_key,
                            &record,
                            OsFilesystemPhase::PermissionVerification,
                        )?;
                        Ok(())
                    }
                }
            })
            .await;

            match join_res {
                Ok(Ok(())) => Ok(ContractTargetCorrupted {
                    holder_scope: confined_scope,
                    corruption_kind: params.corruption_kind,
                }),
                Ok(Err(detail)) => {
                    Err(self.value_refusal(operation_kind, Some(&target_path), detail, None))
                }
                Err(_) => Err(self.value_refusal(
                    operation_kind,
                    Some(&target_path),
                    OsFilesystemFailureDetail::BlockingTaskJoin {
                        phase: OsFilesystemPhase::EntryRead,
                    },
                    None,
                )),
            }
        })
    }
}
