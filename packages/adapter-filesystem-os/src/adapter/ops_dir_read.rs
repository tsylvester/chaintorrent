//! Off-executor blocking implementations of `EnsureScopedDirectory` and `ReadCommittedEntry` for [`super`].

use std::fs::File;
use std::path::Path;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use filesystem_port::declaration::{
    FilesystemPathFormKind, PayloadPersistenceKind, PrincipalPermissionFormDescriptor,
};
use filesystem_port::port::{
    FilesystemEntryKind, FilesystemMissingEntryPolicy, FilesystemReadContent, FilesystemTargetPath,
};
use protocol_products::merkle_commitment::{MerkleRootForm, MerkleRootProduct};
use zeroize::Zeroizing;

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase, OsPermissionViolationKind};
use crate::settings::SAME_VOLUME_STAGING_DIR_NAME;

use super::blocking_types::{BlockingFailure, BlockingOpReturn, BlockingSuccess, MutationGate};
use super::fs_path::{
    ConfinementCheckParams, is_symlink_or_reparse_point, map_io_error, resolve_target_path,
    verify_confinement_chain,
};
use super::fs_perms::{
    create_exclusive_dir_chain, verify_directory_permission, verify_file_permission,
};
use super::integrity::{StreamDigestParams, compute_reader_integrity_digest};
use super::metadata::{
    EntryMetadataRecord, StoredMerkleRecord, read_entry_metadata, write_entry_metadata,
};

pub(super) struct EnsureDirBlockingParams<'a> {
    pub(super) root: &'a Path,
    pub(super) target_path: &'a FilesystemTargetPath,
    pub(super) includes_staging_dir: bool,
    pub(super) gate: &'a MutationGate,
    pub(super) deadline_millis: u64,
}

pub(super) fn execute_ensure_scoped_directory(
    params: EnsureDirBlockingParams<'_>,
) -> BlockingOpReturn {
    let resolved = resolve_target_path(params.root, params.target_path)
        .map_err(BlockingFailure::value_refusal)?;
    verify_confinement_chain(ConfinementCheckParams {
        root: params.root,
        relative_components: &resolved.relative_components,
        path_form_kind: resolved.path_form_kind,
        inspect_staging_dir: params.includes_staging_dir,
        optional_staging_file_name: None,
        optional_backup_file_name: None,
        phase: OsFilesystemPhase::PathResolution,
    })
    .map_err(BlockingFailure::value_refusal)?;

    match std::fs::symlink_metadata(&resolved.disk_path) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::SymlinkOrReparsePoint {
                        path_form_kind: resolved.path_form_kind,
                        phase: OsFilesystemPhase::DirectoryCreation,
                    },
                ));
            }
            if !meta.is_dir() {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::UnexpectedEntryKind {
                        expected_kind: FilesystemEntryKind::Directory,
                        phase: OsFilesystemPhase::DirectoryCreation,
                    },
                ));
            }
            verify_directory_permission(
                params.root,
                &resolved.disk_path,
                Some(&resolved.logical_key),
                OsFilesystemPhase::PermissionVerification,
            )
            .map_err(BlockingFailure::value_refusal)?;
        }
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {}
        Err(io_err) => {
            return Err(BlockingFailure::pre_effect(map_io_error(
                OsFilesystemPhase::DirectoryCreation,
                &io_err,
            )));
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

    let created_directory = create_exclusive_dir_chain(
        params.root,
        &resolved.relative_components,
        OsFilesystemPhase::DirectoryCreation,
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?;

    if params.includes_staging_dir {
        let staging_segs = [String::from(SAME_VOLUME_STAGING_DIR_NAME)];
        let _ = create_exclusive_dir_chain(
            params.root,
            &staging_segs,
            OsFilesystemPhase::DirectoryCreation,
        )
        .map_err(BlockingFailure::ambiguous_in_flight)?;
    }

    let dir_record =
        EntryMetadataRecord::for_directory(PrincipalPermissionFormDescriptor::DirectoryExclusive);
    write_entry_metadata(
        params.root,
        &resolved.logical_key,
        &dir_record,
        OsFilesystemPhase::DirectoryCreation,
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?;

    Ok(BlockingSuccess::DirectoryEnsured {
        created_directory,
        staging_directory_ensured: params.includes_staging_dir,
    })
}

pub(super) struct ReadEntryBlockingParams<'a> {
    pub(super) root: &'a Path,
    pub(super) target_path: &'a FilesystemTargetPath,
    pub(super) principal_permission: PrincipalPermissionFormDescriptor,
    pub(super) missing_entry_policy: FilesystemMissingEntryPolicy,
    pub(super) optional_expected_secret_form: Option<SecretFormDescriptor>,
    pub(super) expected_merkle_root_form: Option<MerkleRootForm>,
    pub(super) expected_merkle_root: Option<MerkleRootProduct>,
    pub(super) plan_max_io_bytes: u64,
    pub(super) settings_max_io_bytes: u64,
}

fn integrity_mismatch_detail(path_form_kind: FilesystemPathFormKind) -> OsFilesystemFailureDetail {
    match path_form_kind {
        FilesystemPathFormKind::ContentAddressedMerkle => {
            OsFilesystemFailureDetail::MerkleCommitmentMismatch { path_form_kind }
        }
        FilesystemPathFormKind::RootDirectory
        | FilesystemPathFormKind::NamedRelativeEntry
        | FilesystemPathFormKind::IdentityPartitioned
        | FilesystemPathFormKind::SameVolumeStagingTemp => {
            OsFilesystemFailureDetail::IdempotentTargetContentMismatch { path_form_kind }
        }
    }
}

pub(super) fn execute_read_committed_entry(
    params: ReadEntryBlockingParams<'_>,
) -> BlockingOpReturn {
    let resolved = resolve_target_path(params.root, params.target_path)
        .map_err(BlockingFailure::value_refusal)?;
    verify_confinement_chain(ConfinementCheckParams {
        root: params.root,
        relative_components: &resolved.relative_components,
        path_form_kind: resolved.path_form_kind,
        inspect_staging_dir: false,
        optional_staging_file_name: None,
        optional_backup_file_name: None,
        phase: OsFilesystemPhase::PathResolution,
    })
    .map_err(BlockingFailure::value_refusal)?;

    let meta = match std::fs::symlink_metadata(&resolved.disk_path) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            return match params.missing_entry_policy {
                FilesystemMissingEntryPolicy::ReportAbsent => Ok(BlockingSuccess::ReadAbsent),
                FilesystemMissingEntryPolicy::RefuseWhenMissing => Err(
                    BlockingFailure::value_refusal(OsFilesystemFailureDetail::MissingTargetEntry {
                        path_form_kind: resolved.path_form_kind,
                    }),
                ),
            };
        }
        Err(io_err) => {
            return Err(BlockingFailure::pre_effect(map_io_error(
                OsFilesystemPhase::EntryRead,
                &io_err,
            )));
        }
    };

    if is_symlink_or_reparse_point(&meta) {
        return Err(BlockingFailure::value_refusal(
            OsFilesystemFailureDetail::SymlinkOrReparsePoint {
                path_form_kind: resolved.path_form_kind,
                phase: OsFilesystemPhase::EntryRead,
            },
        ));
    }

    if meta.is_dir() {
        if params.principal_permission != PrincipalPermissionFormDescriptor::DirectoryExclusive {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::PermissionPosture {
                    permission_form: params.principal_permission,
                    violation: OsPermissionViolationKind::OverPermissiveAccessMode,
                },
            ));
        }
        verify_directory_permission(
            params.root,
            &resolved.disk_path,
            Some(&resolved.logical_key),
            OsFilesystemPhase::PermissionVerification,
        )
        .map_err(BlockingFailure::value_refusal)?;
        if params.optional_expected_secret_form.is_some()
            || params.expected_merkle_root_form.is_some()
        {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::UnexpectedEntryKind {
                    expected_kind: FilesystemEntryKind::RegularFile,
                    phase: OsFilesystemPhase::EntryRead,
                },
            ));
        }
        return Ok(BlockingSuccess::ReadDirectory {
            observed_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        });
    }

    let disk_len = meta.len();
    if disk_len > params.plan_max_io_bytes {
        return Err(BlockingFailure::value_refusal_with_setting(
            OsFilesystemFailureDetail::ReadEntryExceedsMaxIo {
                actual_bytes: disk_len,
                max_io_bytes: params.plan_max_io_bytes,
            },
            "plan_params.max_io_bytes",
            disk_len,
            params.plan_max_io_bytes,
        ));
    }
    if disk_len > params.settings_max_io_bytes {
        return Err(BlockingFailure::value_refusal_with_setting(
            OsFilesystemFailureDetail::ReadEntryExceedsMaxIo {
                actual_bytes: disk_len,
                max_io_bytes: params.settings_max_io_bytes,
            },
            "settings.max_io_bytes",
            disk_len,
            params.settings_max_io_bytes,
        ));
    }

    let optional_record = read_entry_metadata(
        params.root,
        &resolved.logical_key,
        OsFilesystemPhase::EntryRead,
    )
    .map_err(BlockingFailure::value_refusal)?;

    verify_file_permission(
        params.root,
        &meta,
        params.principal_permission,
        optional_record.as_ref(),
    )
    .map_err(BlockingFailure::value_refusal)?;

    let Some(record) = optional_record else {
        return Err(BlockingFailure::value_refusal(integrity_mismatch_detail(
            resolved.path_form_kind,
        )));
    };
    if record.entry_kind != FilesystemEntryKind::RegularFile {
        return Err(BlockingFailure::value_refusal(
            OsFilesystemFailureDetail::UnexpectedEntryKind {
                expected_kind: FilesystemEntryKind::RegularFile,
                phase: OsFilesystemPhase::EntryRead,
            },
        ));
    }

    let mut file = File::open(&resolved.disk_path).map_err(|io_err| {
        BlockingFailure::pre_effect(map_io_error(OsFilesystemPhase::EntryRead, &io_err))
    })?;
    let effective_max = params.plan_max_io_bytes.min(params.settings_max_io_bytes);
    let cap_usize = usize::try_from(disk_len).unwrap_or(0_usize);
    let mut collected = Zeroizing::new(Vec::with_capacity(cap_usize));
    let (streamed_len, streamed_digest) = compute_reader_integrity_digest(
        &mut file,
        StreamDigestParams {
            phase: OsFilesystemPhase::EntryRead,
            max_bytes: effective_max,
        },
        Some(&mut collected),
    )
    .map_err(BlockingFailure::value_refusal)?;

    if streamed_len != record.byte_length || streamed_digest != record.integrity_digest {
        return Err(BlockingFailure::value_refusal(integrity_mismatch_detail(
            resolved.path_form_kind,
        )));
    }

    let optional_verified_merkle_root = match params.expected_merkle_root_form {
        None => None,
        Some(expected_form) => {
            let Some(stored_merkle) = record.optional_merkle_record else {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::MerkleCommitmentMismatch {
                        path_form_kind: resolved.path_form_kind,
                    },
                ));
            };
            if stored_merkle.form != expected_form {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::MerkleCommitmentMismatch {
                        path_form_kind: resolved.path_form_kind,
                    },
                ));
            }
            if let Some(ref requested_product) = params.expected_merkle_root {
                let requested_rec = StoredMerkleRecord::from_product(requested_product)
                    .map_err(BlockingFailure::value_refusal)?;
                if requested_rec != Some(stored_merkle) {
                    return Err(BlockingFailure::value_refusal(
                        OsFilesystemFailureDetail::MerkleCommitmentMismatch {
                            path_form_kind: resolved.path_form_kind,
                        },
                    ));
                }
            }
            let Some(product) = stored_merkle.to_product() else {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::MerkleCommitmentMismatch {
                        path_form_kind: resolved.path_form_kind,
                    },
                ));
            };
            Some(product)
        }
    };

    let content = match (
        record.persistence_kind,
        params.optional_expected_secret_form,
    ) {
        (PayloadPersistenceKind::CustodyProtectedSecret, None) => {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::PermissionPosture {
                    permission_form: params.principal_permission,
                    violation: OsPermissionViolationKind::OverPermissiveAccessMode,
                },
            ));
        }
        (PayloadPersistenceKind::CustodyProtectedSecret, Some(expected_secret_form)) => {
            if record.optional_secret_form != Some(expected_secret_form) {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::IdempotentTargetContentMismatch {
                        path_form_kind: resolved.path_form_kind,
                    },
                ));
            }
            let raw = std::mem::take(&mut *collected);
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: expected_secret_form,
                secret_bytes: raw,
            })
            .map_err(|err| {
                BlockingFailure::value_refusal(OsFilesystemFailureDetail::SecretWrapper(err))
            })?;
            FilesystemReadContent::CustodyProtectedSecret(secret)
        }
        (PayloadPersistenceKind::PublicOrAtRestCiphertext, Some(expected_secret_form)) => {
            let raw = std::mem::take(&mut *collected);
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: expected_secret_form,
                secret_bytes: raw,
            })
            .map_err(|err| {
                BlockingFailure::value_refusal(OsFilesystemFailureDetail::SecretWrapper(err))
            })?;
            FilesystemReadContent::CustodyProtectedSecret(secret)
        }
        (PayloadPersistenceKind::PublicOrAtRestCiphertext, None) => {
            let raw = std::mem::take(&mut *collected);
            FilesystemReadContent::PublicOrAtRestCiphertext(raw)
        }
    };

    Ok(BlockingSuccess::ReadRegularFile {
        observed_permission: record.permission_form,
        byte_length: streamed_len,
        content,
        optional_verified_merkle_root,
    })
}
