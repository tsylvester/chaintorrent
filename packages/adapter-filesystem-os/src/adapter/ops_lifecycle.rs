//! Off-executor blocking implementations of `FinalizeProvisionalWrite`, `CompensateProvisionalWrite`, and `RemoveScopedEntry` for [`super`].

use std::fs::File;
use std::path::Path;

use filesystem_port::declaration::{
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};
use filesystem_port::port::{
    CompensableRollbackMode, FilesystemEntryKind, FilesystemTargetPath, StagingArtifactRole,
};

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase, OsIoFailureKind};

use super::blocking_types::{BlockingFailure, BlockingOpReturn, BlockingSuccess, MutationGate};
use super::fs_path::{
    ConfinementCheckParams, is_symlink_or_reparse_point, map_io_error, resolve_target_path,
    staging_artifact_disk_path, verify_confinement_chain,
};
use super::fs_perms::{
    apply_file_permission, create_exclusive_dir_chain, make_file_writable_for_replace_or_scrub,
    scrub_and_remove_file, sync_parent_directory, verify_file_permission,
};
use super::integrity::{StreamDigestParams, compute_reader_integrity_digest};
use super::metadata::{read_entry_metadata, remove_entry_metadata, write_entry_metadata};

pub(super) struct FinalizeProvisionalBlockingParams<'a> {
    pub(super) root: &'a Path,
    pub(super) target_path: &'a FilesystemTargetPath,
    pub(super) provisional_staging_key: StagingTempKeyDescriptor,
    pub(super) gate: &'a MutationGate,
    pub(super) deadline_millis: u64,
}

pub(super) fn execute_finalize_provisional_write(
    params: FinalizeProvisionalBlockingParams<'_>,
) -> BlockingOpReturn {
    let resolved = resolve_target_path(params.root, params.target_path)
        .map_err(BlockingFailure::value_refusal)?;
    let (bak_disk_path, bak_logical_key, bak_file_name) = staging_artifact_disk_path(
        params.root,
        &params.provisional_staging_key,
        StagingArtifactRole::ProvisionalBackup,
    );
    verify_confinement_chain(ConfinementCheckParams {
        root: params.root,
        relative_components: &resolved.relative_components,
        path_form_kind: resolved.path_form_kind,
        inspect_staging_dir: true,
        optional_staging_file_name: Some(&bak_file_name),
        optional_backup_file_name: None,
        phase: OsFilesystemPhase::PathResolution,
    })
    .map_err(BlockingFailure::value_refusal)?;

    let bak_exists = match std::fs::symlink_metadata(&bak_disk_path) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::SymlinkOrReparsePoint {
                        path_form_kind:
                            filesystem_port::declaration::FilesystemPathFormKind::SameVolumeStagingTemp,
                        phase: OsFilesystemPhase::BackupRetirement,
                    },
                ));
            }
            true
        }
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => false,
        Err(io_err) => {
            return Err(BlockingFailure::pre_effect(map_io_error(
                OsFilesystemPhase::BackupRetirement,
                &io_err,
            )));
        }
    };

    if !bak_exists {
        return Ok(BlockingSuccess::ProvisionalWriteFinalized {
            provisional_staging_key: params.provisional_staging_key,
            retired_backup_file: false,
        });
    }

    if !params.gate.try_enter_in_flight() {
        return Err(BlockingFailure::pre_effect(
            OsFilesystemFailureDetail::CallDeadlineExceeded {
                deadline_millis: params.deadline_millis,
                phase: OsFilesystemPhase::DeadlineEnforcement,
            },
        ));
    }

    scrub_and_remove_file(&bak_disk_path, OsFilesystemPhase::BackupRetirement)
        .map_err(BlockingFailure::ambiguous_in_flight)?;
    remove_entry_metadata(
        params.root,
        &bak_logical_key,
        OsFilesystemPhase::BackupRetirement,
    )
    .map_err(BlockingFailure::settled_post_effect)?;

    Ok(BlockingSuccess::ProvisionalWriteFinalized {
        provisional_staging_key: params.provisional_staging_key,
        retired_backup_file: true,
    })
}

pub(super) struct CompensateProvisionalBlockingParams<'a> {
    pub(super) root: &'a Path,
    pub(super) target_path: &'a FilesystemTargetPath,
    pub(super) principal_permission: PrincipalPermissionFormDescriptor,
    pub(super) provisional_staging_key: StagingTempKeyDescriptor,
    pub(super) rollback_mode: CompensableRollbackMode,
    pub(super) is_resume: bool,
    pub(super) gate: &'a MutationGate,
    pub(super) deadline_millis: u64,
}

pub(super) fn execute_compensate_provisional_write(
    params: CompensateProvisionalBlockingParams<'_>,
) -> BlockingOpReturn {
    let resolved = resolve_target_path(params.root, params.target_path)
        .map_err(BlockingFailure::value_refusal)?;
    let (bak_disk_path, bak_logical_key, bak_file_name) = staging_artifact_disk_path(
        params.root,
        &params.provisional_staging_key,
        StagingArtifactRole::ProvisionalBackup,
    );
    verify_confinement_chain(ConfinementCheckParams {
        root: params.root,
        relative_components: &resolved.relative_components,
        path_form_kind: resolved.path_form_kind,
        inspect_staging_dir: true,
        optional_staging_file_name: Some(&bak_file_name),
        optional_backup_file_name: None,
        phase: OsFilesystemPhase::PathResolution,
    })
    .map_err(BlockingFailure::value_refusal)?;

    match params.rollback_mode {
        CompensableRollbackMode::RestoreProvisionalBackup => {
            if let Ok(bak_meta) = std::fs::symlink_metadata(&bak_disk_path) {
                if is_symlink_or_reparse_point(&bak_meta) || !bak_meta.is_file() {
                    return Err(BlockingFailure::value_refusal(
                        OsFilesystemFailureDetail::UnexpectedEntryKind {
                            expected_kind: FilesystemEntryKind::RegularFile,
                            phase: OsFilesystemPhase::ProvisionalRollback,
                        },
                    ));
                }
                let bak_record = read_entry_metadata(
                    params.root,
                    &bak_logical_key,
                    OsFilesystemPhase::ProvisionalRollback,
                )
                .map_err(BlockingFailure::value_refusal)?;
                if !params.gate.try_enter_in_flight() {
                    return Err(BlockingFailure::pre_effect(
                        OsFilesystemFailureDetail::CallDeadlineExceeded {
                            deadline_millis: params.deadline_millis,
                            phase: OsFilesystemPhase::DeadlineEnforcement,
                        },
                    ));
                }
                let parent_count = resolved.relative_components.len().saturating_sub(1);
                let _ = create_exclusive_dir_chain(
                    params.root,
                    &resolved.relative_components[..parent_count],
                    OsFilesystemPhase::ProvisionalRollback,
                )
                .map_err(BlockingFailure::ambiguous_in_flight)?;
                if resolved.disk_path.exists() {
                    make_file_writable_for_replace_or_scrub(
                        &resolved.disk_path,
                        OsFilesystemPhase::ProvisionalRollback,
                    )
                    .map_err(BlockingFailure::ambiguous_in_flight)?;
                }
                std::fs::rename(&bak_disk_path, &resolved.disk_path).map_err(|io_err| {
                    BlockingFailure::ambiguous_in_flight(map_io_error(
                        OsFilesystemPhase::ProvisionalRollback,
                        &io_err,
                    ))
                })?;
                let restore_perm = bak_record
                    .as_ref()
                    .map_or(params.principal_permission, |r| r.permission_form);
                apply_file_permission(
                    &resolved.disk_path,
                    restore_perm,
                    OsFilesystemPhase::ProvisionalRollback,
                )
                .map_err(BlockingFailure::settled_post_effect)?;
                sync_parent_directory(&resolved.disk_path)
                    .map_err(BlockingFailure::settled_post_effect)?;
                if let Some(record) = bak_record {
                    write_entry_metadata(
                        params.root,
                        &resolved.logical_key,
                        &record,
                        OsFilesystemPhase::ProvisionalRollback,
                    )
                    .map_err(BlockingFailure::settled_post_effect)?;
                }
                let _ = remove_entry_metadata(
                    params.root,
                    &bak_logical_key,
                    OsFilesystemPhase::ProvisionalRollback,
                );
                return Ok(BlockingSuccess::ProvisionalWriteCompensated {
                    provisional_staging_key: params.provisional_staging_key,
                    rollback_mode: params.rollback_mode,
                    restored_or_removed: true,
                });
            }

            // `.bak` absent: allow idempotent convergence strictly on `ResumeByKey` with verified committed target.
            if params.is_resume
                && let Ok(existing_meta) = std::fs::symlink_metadata(&resolved.disk_path)
                && existing_meta.is_file()
                && let Some(existing_record) = read_entry_metadata(
                    params.root,
                    &resolved.logical_key,
                    OsFilesystemPhase::ProvisionalRollback,
                )
                .map_err(BlockingFailure::value_refusal)?
                && verify_file_permission(
                    params.root,
                    &existing_meta,
                    params.principal_permission,
                    Some(&existing_record),
                )
                .is_ok()
                && let Ok(mut file) = File::open(&resolved.disk_path)
                && let Ok((len, digest)) = compute_reader_integrity_digest(
                    &mut file,
                    StreamDigestParams {
                        phase: OsFilesystemPhase::ProvisionalRollback,
                        max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                    },
                    None,
                )
                && len == existing_record.byte_length
                && digest == existing_record.integrity_digest
            {
                return Ok(BlockingSuccess::ProvisionalWriteCompensated {
                    provisional_staging_key: params.provisional_staging_key,
                    rollback_mode: params.rollback_mode,
                    restored_or_removed: false,
                });
            }

            Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::MissingProvisionalBackup {
                    rollback_mode: params.rollback_mode,
                },
            ))
        }
        CompensableRollbackMode::RemoveNewlyCreatedTarget => {
            let target_exists = match std::fs::symlink_metadata(&resolved.disk_path) {
                Ok(meta) => {
                    if meta.is_dir() {
                        return Err(BlockingFailure::value_refusal(
                            OsFilesystemFailureDetail::UnexpectedEntryKind {
                                expected_kind: FilesystemEntryKind::RegularFile,
                                phase: OsFilesystemPhase::ProvisionalRollback,
                            },
                        ));
                    }
                    true
                }
                Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => false,
                Err(io_err) => {
                    return Err(BlockingFailure::pre_effect(map_io_error(
                        OsFilesystemPhase::ProvisionalRollback,
                        &io_err,
                    )));
                }
            };
            let bak_exists = std::fs::symlink_metadata(&bak_disk_path).is_ok();
            if !target_exists && !bak_exists {
                return Ok(BlockingSuccess::ProvisionalWriteCompensated {
                    provisional_staging_key: params.provisional_staging_key,
                    rollback_mode: params.rollback_mode,
                    restored_or_removed: false,
                });
            }
            if !params.gate.try_enter_in_flight() {
                return Err(BlockingFailure::pre_effect(
                    OsFilesystemFailureDetail::CallDeadlineExceeded {
                        deadline_millis: params.deadline_millis,
                        phase: OsFilesystemPhase::DeadlineEnforcement,
                    },
                ));
            }
            if target_exists {
                scrub_and_remove_file(&resolved.disk_path, OsFilesystemPhase::ProvisionalRollback)
                    .map_err(BlockingFailure::ambiguous_in_flight)?;
                let _ = remove_entry_metadata(
                    params.root,
                    &resolved.logical_key,
                    OsFilesystemPhase::ProvisionalRollback,
                );
            }
            if bak_exists {
                scrub_and_remove_file(&bak_disk_path, OsFilesystemPhase::ProvisionalRollback)
                    .map_err(BlockingFailure::ambiguous_in_flight)?;
                let _ = remove_entry_metadata(
                    params.root,
                    &bak_logical_key,
                    OsFilesystemPhase::ProvisionalRollback,
                );
            }
            Ok(BlockingSuccess::ProvisionalWriteCompensated {
                provisional_staging_key: params.provisional_staging_key,
                rollback_mode: params.rollback_mode,
                restored_or_removed: target_exists,
            })
        }
    }
}

pub(super) struct RemoveEntryBlockingParams<'a> {
    pub(super) root: &'a Path,
    pub(super) target_path: &'a FilesystemTargetPath,
    pub(super) gate: &'a MutationGate,
    pub(super) deadline_millis: u64,
}

pub(super) fn execute_remove_scoped_entry(
    params: RemoveEntryBlockingParams<'_>,
) -> BlockingOpReturn {
    let resolved = resolve_target_path(params.root, params.target_path)
        .map_err(BlockingFailure::value_refusal)?;
    let is_staging = matches!(
        params.target_path.spec(),
        filesystem_port::port::FilesystemTargetPathSpec::SameVolumeStagingTemp { .. }
    );
    verify_confinement_chain(ConfinementCheckParams {
        root: params.root,
        relative_components: &resolved.relative_components,
        path_form_kind: resolved.path_form_kind,
        inspect_staging_dir: is_staging,
        optional_staging_file_name: None,
        optional_backup_file_name: None,
        phase: OsFilesystemPhase::PathResolution,
    })
    .map_err(BlockingFailure::value_refusal)?;

    let meta = match std::fs::symlink_metadata(&resolved.disk_path) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BlockingSuccess::ScopedEntryRemoved {
                existed_prior_to_removal: false,
            });
        }
        Err(io_err) => {
            return Err(BlockingFailure::pre_effect(map_io_error(
                OsFilesystemPhase::EntryRemoval,
                &io_err,
            )));
        }
    };

    if is_symlink_or_reparse_point(&meta) {
        return Err(BlockingFailure::value_refusal(
            OsFilesystemFailureDetail::SymlinkOrReparsePoint {
                path_form_kind: resolved.path_form_kind,
                phase: OsFilesystemPhase::EntryRemoval,
            },
        ));
    }

    if meta.is_dir() {
        let mut entries = std::fs::read_dir(&resolved.disk_path).map_err(|io_err| {
            BlockingFailure::pre_effect(map_io_error(OsFilesystemPhase::EntryRemoval, &io_err))
        })?;
        if entries.next().is_some() {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::IoOperation {
                    phase: OsFilesystemPhase::EntryRemoval,
                    io_kind: OsIoFailureKind::DirectoryNotEmpty,
                    optional_raw_os_error: None,
                },
            ));
        }
        drop(entries);

        if !params.gate.try_enter_in_flight() {
            return Err(BlockingFailure::pre_effect(
                OsFilesystemFailureDetail::CallDeadlineExceeded {
                    deadline_millis: params.deadline_millis,
                    phase: OsFilesystemPhase::DeadlineEnforcement,
                },
            ));
        }
        match std::fs::remove_dir(&resolved.disk_path) {
            Ok(()) => {
                let _ = remove_entry_metadata(
                    params.root,
                    &resolved.logical_key,
                    OsFilesystemPhase::EntryRemoval,
                );
                return Ok(BlockingSuccess::ScopedEntryRemoved {
                    existed_prior_to_removal: true,
                });
            }
            Err(io_err) if io_err.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::IoOperation {
                        phase: OsFilesystemPhase::EntryRemoval,
                        io_kind: OsIoFailureKind::DirectoryNotEmpty,
                        optional_raw_os_error: io_err.raw_os_error(),
                    },
                ));
            }
            Err(io_err) => {
                return Err(BlockingFailure::ambiguous_in_flight(map_io_error(
                    OsFilesystemPhase::EntryRemoval,
                    &io_err,
                )));
            }
        }
    }

    if !params.gate.try_enter_in_flight() {
        return Err(BlockingFailure::pre_effect(
            OsFilesystemFailureDetail::CallDeadlineExceeded {
                deadline_millis: params.deadline_millis,
                phase: OsFilesystemPhase::DeadlineEnforcement,
            },
        ));
    }
    scrub_and_remove_file(&resolved.disk_path, OsFilesystemPhase::EntryRemoval)
        .map_err(BlockingFailure::ambiguous_in_flight)?;
    let _ = remove_entry_metadata(
        params.root,
        &resolved.logical_key,
        OsFilesystemPhase::EntryRemoval,
    );
    Ok(BlockingSuccess::ScopedEntryRemoved {
        existed_prior_to_removal: true,
    })
}
