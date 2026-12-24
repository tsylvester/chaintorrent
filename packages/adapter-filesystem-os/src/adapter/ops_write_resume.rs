//! Off-executor blocking implementation of `ResumeByKey` `AtomicTempThenRenameWrite` for [`super`].

use std::fs::File;
use std::path::Path;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::KEYED_DIGEST_BYTE_LENGTH;
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, FilesystemPathFormKind,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};
use filesystem_port::port::{
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemTargetPath,
    ProvisionalBackupOutcome, StagingArtifactRole,
};
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase};

use super::blocking_types::{BlockingFailure, BlockingOpReturn, BlockingSuccess, MutationGate};
use super::fs_path::{
    ConfinementCheckParams, is_symlink_or_reparse_point, map_io_error, resolve_target_path,
    staging_artifact_disk_path, verify_confinement_chain,
};
use super::fs_perms::{
    apply_file_permission, create_exclusive_dir_chain, make_file_writable_for_replace_or_scrub,
    sync_parent_directory, verify_file_permission,
};
use super::integrity::{StreamDigestParams, compute_reader_integrity_digest};
use super::metadata::{
    EntryMetadataRecord, StoredMerkleRecord, read_entry_metadata, remove_entry_metadata,
    write_entry_metadata,
};
use super::ops_write::{
    capture_provisional_backup, integrity_mismatch_detail, persistence_parts,
    verify_existing_matches_record,
};

pub(super) struct ResumeAtomicWriteBlockingParams<'a> {
    pub(super) root: &'a Path,
    pub(super) target_path: &'a FilesystemTargetPath,
    pub(super) principal_permission: PrincipalPermissionFormDescriptor,
    pub(super) prior_staging_key: StagingTempKeyDescriptor,
    pub(super) write_form: AtomicWriteFormDescriptor,
    pub(super) replacement_policy: AtomicTargetReplacementPolicy,
    pub(super) settled_output_custody: OutputSlotCustodyMode,
    pub(super) optional_expected_byte_length: Option<u64>,
    pub(super) optional_merkle_root: Option<MerkleRootProduct>,
    pub(super) plan_max_io_bytes: u64,
    pub(super) settings_max_io_bytes: u64,
    pub(super) gate: &'a MutationGate,
    pub(super) deadline_millis: u64,
}

fn check_resume_byte_bounds(
    actual_bytes: u64,
    write_max: u64,
    plan_max: u64,
    settings_max: u64,
    optional_expected: Option<u64>,
) -> Result<(), BlockingFailure> {
    if actual_bytes > write_max {
        return Err(BlockingFailure::value_refusal_with_setting(
            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes,
                max_io_bytes: write_max,
            },
            "write_form.max_payload_bytes",
            actual_bytes,
            write_max,
        ));
    }
    if actual_bytes > plan_max {
        return Err(BlockingFailure::value_refusal_with_setting(
            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes,
                max_io_bytes: plan_max,
            },
            "plan_params.max_io_bytes",
            actual_bytes,
            plan_max,
        ));
    }
    if actual_bytes > settings_max {
        return Err(BlockingFailure::value_refusal_with_setting(
            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes,
                max_io_bytes: settings_max,
            },
            "settings.max_io_bytes",
            actual_bytes,
            settings_max,
        ));
    }
    if let Some(expected_bytes) = optional_expected
        && actual_bytes != expected_bytes
    {
        return Err(BlockingFailure::value_refusal(
            OsFilesystemFailureDetail::ResumeByteLengthMismatch {
                expected_bytes,
                actual_bytes,
            },
        ));
    }
    Ok(())
}

fn check_record_matches_resume(
    record: &EntryMetadataRecord,
    actual_len: u64,
    actual_digest: [u8; KEYED_DIGEST_BYTE_LENGTH],
    expected_persistence: PayloadPersistenceClass,
    expected_merkle: Option<StoredMerkleRecord>,
    path_form_kind: FilesystemPathFormKind,
) -> Result<(), BlockingFailure> {
    if actual_len != record.byte_length || actual_digest != record.integrity_digest {
        return Err(BlockingFailure::value_refusal(integrity_mismatch_detail(
            path_form_kind,
        )));
    }
    let (exp_kind, exp_secret) = persistence_parts(expected_persistence);
    if record.persistence_kind != exp_kind || record.optional_secret_form != exp_secret {
        return Err(BlockingFailure::value_refusal(
            OsFilesystemFailureDetail::IdempotentTargetContentMismatch { path_form_kind },
        ));
    }
    if let Some(req_merkle) = expected_merkle
        && record.optional_merkle_record != Some(req_merkle)
    {
        return Err(BlockingFailure::value_refusal(
            OsFilesystemFailureDetail::MerkleCommitmentMismatch { path_form_kind },
        ));
    }
    Ok(())
}

pub(super) fn execute_resume_atomic_write(
    params: ResumeAtomicWriteBlockingParams<'_>,
) -> BlockingOpReturn {
    let resolved = resolve_target_path(params.root, params.target_path)
        .map_err(BlockingFailure::value_refusal)?;
    let (tmp_disk_path, tmp_logical_key, tmp_file_name) = staging_artifact_disk_path(
        params.root,
        &params.prior_staging_key,
        StagingArtifactRole::StagingTemp,
    );
    let optional_backup_file_name = match params.replacement_policy {
        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => None,
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
            Some(params.prior_staging_key.provisional_backup_file_name())
        }
    };
    verify_confinement_chain(ConfinementCheckParams {
        root: params.root,
        relative_components: &resolved.relative_components,
        path_form_kind: resolved.path_form_kind,
        inspect_staging_dir: true,
        optional_staging_file_name: Some(&tmp_file_name),
        optional_backup_file_name,
        phase: OsFilesystemPhase::PathResolution,
    })
    .map_err(BlockingFailure::value_refusal)?;

    let expected_merkle_rec = match &params.optional_merkle_root {
        Some(product) => {
            StoredMerkleRecord::from_product(product).map_err(BlockingFailure::value_refusal)?
        }
        None => None,
    };

    if let Ok(tmp_meta) = std::fs::symlink_metadata(&tmp_disk_path) {
        if is_symlink_or_reparse_point(&tmp_meta) {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::SymlinkOrReparsePoint {
                    path_form_kind: FilesystemPathFormKind::SameVolumeStagingTemp,
                    phase: OsFilesystemPhase::AtomicRename,
                },
            ));
        }
        if !tmp_meta.is_file() {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::UnexpectedEntryKind {
                    expected_kind: FilesystemEntryKind::RegularFile,
                    phase: OsFilesystemPhase::AtomicRename,
                },
            ));
        }
        let tmp_len = tmp_meta.len();
        check_resume_byte_bounds(
            tmp_len,
            params.write_form.max_payload_bytes(),
            params.plan_max_io_bytes,
            params.settings_max_io_bytes,
            params.optional_expected_byte_length,
        )?;
        let Some(tmp_record) = read_entry_metadata(
            params.root,
            &tmp_logical_key,
            OsFilesystemPhase::AtomicRename,
        )
        .map_err(BlockingFailure::value_refusal)?
        else {
            return Err(BlockingFailure::value_refusal(integrity_mismatch_detail(
                resolved.path_form_kind,
            )));
        };
        verify_file_permission(
            params.root,
            &tmp_meta,
            params.principal_permission,
            Some(&tmp_record),
        )
        .map_err(BlockingFailure::value_refusal)?;

        let mut tmp_file = File::open(&tmp_disk_path).map_err(|io_err| {
            BlockingFailure::pre_effect(map_io_error(OsFilesystemPhase::AtomicRename, &io_err))
        })?;
        let (streamed_len, streamed_digest) = compute_reader_integrity_digest(
            &mut tmp_file,
            StreamDigestParams {
                phase: OsFilesystemPhase::AtomicRename,
                max_bytes: params.write_form.max_payload_bytes(),
            },
            None,
        )
        .map_err(BlockingFailure::value_refusal)?;
        drop(tmp_file);

        check_record_matches_resume(
            &tmp_record,
            streamed_len,
            streamed_digest,
            params.write_form.payload_persistence(),
            expected_merkle_rec,
            resolved.path_form_kind,
        )?;

        if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved.disk_path) {
            if existing_meta.is_dir() {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::UnexpectedEntryKind {
                        expected_kind: FilesystemEntryKind::RegularFile,
                        phase: OsFilesystemPhase::AtomicRename,
                    },
                ));
            }
            if params.replacement_policy == AtomicTargetReplacementPolicy::CreateOrIdempotentMatch {
                let identical = verify_existing_matches_record(
                    params.root,
                    &resolved.disk_path,
                    &resolved.logical_key,
                    &tmp_record,
                    params.write_form.max_payload_bytes(),
                )?;
                if !identical {
                    return Err(BlockingFailure::value_refusal(
                        OsFilesystemFailureDetail::IdempotentTargetContentMismatch {
                            path_form_kind: resolved.path_form_kind,
                        },
                    ));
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

        let parent_count = resolved.relative_components.len().saturating_sub(1);
        let _ = create_exclusive_dir_chain(
            params.root,
            &resolved.relative_components[..parent_count],
            OsFilesystemPhase::DirectoryCreation,
        )
        .map_err(BlockingFailure::ambiguous_in_flight)?;

        let provisional_backup_state = match params.replacement_policy {
            AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
                ProvisionalBackupOutcome::NotApplicable
            }
            AtomicTargetReplacementPolicy::ProvisionalBackupSwap => capture_provisional_backup(
                params.root,
                &resolved.disk_path,
                &resolved.logical_key,
                &params.prior_staging_key,
                params.principal_permission,
            )?,
        };

        apply_file_permission(
            &tmp_disk_path,
            params.principal_permission,
            OsFilesystemPhase::AtomicRename,
        )
        .map_err(BlockingFailure::ambiguous_in_flight)?;
        if resolved.disk_path.exists() {
            make_file_writable_for_replace_or_scrub(
                &resolved.disk_path,
                OsFilesystemPhase::AtomicRename,
            )
            .map_err(BlockingFailure::ambiguous_in_flight)?;
        }
        std::fs::rename(&tmp_disk_path, &resolved.disk_path).map_err(|io_err| {
            BlockingFailure::ambiguous_in_flight(map_io_error(
                OsFilesystemPhase::AtomicRename,
                &io_err,
            ))
        })?;
        sync_parent_directory(&resolved.disk_path).map_err(BlockingFailure::settled_post_effect)?;
        write_entry_metadata(
            params.root,
            &resolved.logical_key,
            &tmp_record,
            OsFilesystemPhase::ParentDirectorySync,
        )
        .map_err(BlockingFailure::settled_post_effect)?;
        let _ = remove_entry_metadata(
            params.root,
            &tmp_logical_key,
            OsFilesystemPhase::ParentDirectorySync,
        );

        let verified_merkle = params.optional_merkle_root.or_else(|| {
            tmp_record
                .optional_merkle_record
                .and_then(StoredMerkleRecord::to_product)
        });
        return Ok(BlockingSuccess::AtomicWriteCommitted {
            staging_key: params.prior_staging_key,
            committed_byte_length: streamed_len,
            settlement_kind: FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume,
            provisional_backup_state,
            settled_output_custody: params.settled_output_custody,
            optional_verified_merkle_root: verified_merkle,
        });
    }

    let existing_meta = match std::fs::symlink_metadata(&resolved.disk_path) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::MissingStagingArtifact {
                    artifact_role: StagingArtifactRole::StagingTemp,
                },
            ));
        }
        Err(io_err) => {
            return Err(BlockingFailure::pre_effect(map_io_error(
                OsFilesystemPhase::EntryRead,
                &io_err,
            )));
        }
    };
    if !existing_meta.is_file() {
        return Err(BlockingFailure::value_refusal(
            OsFilesystemFailureDetail::UnexpectedEntryKind {
                expected_kind: FilesystemEntryKind::RegularFile,
                phase: OsFilesystemPhase::EntryRead,
            },
        ));
    }
    let existing_len = existing_meta.len();
    check_resume_byte_bounds(
        existing_len,
        params.write_form.max_payload_bytes(),
        params.plan_max_io_bytes,
        params.settings_max_io_bytes,
        params.optional_expected_byte_length,
    )?;
    let Some(existing_record) = read_entry_metadata(
        params.root,
        &resolved.logical_key,
        OsFilesystemPhase::EntryRead,
    )
    .map_err(BlockingFailure::value_refusal)?
    else {
        return Err(BlockingFailure::value_refusal(integrity_mismatch_detail(
            resolved.path_form_kind,
        )));
    };
    verify_file_permission(
        params.root,
        &existing_meta,
        params.principal_permission,
        Some(&existing_record),
    )
    .map_err(BlockingFailure::value_refusal)?;
    let mut existing_file = File::open(&resolved.disk_path).map_err(|io_err| {
        BlockingFailure::pre_effect(map_io_error(OsFilesystemPhase::EntryRead, &io_err))
    })?;
    let (streamed_len, streamed_digest) = compute_reader_integrity_digest(
        &mut existing_file,
        StreamDigestParams {
            phase: OsFilesystemPhase::EntryRead,
            max_bytes: params.write_form.max_payload_bytes(),
        },
        None,
    )
    .map_err(BlockingFailure::value_refusal)?;

    check_record_matches_resume(
        &existing_record,
        streamed_len,
        streamed_digest,
        params.write_form.payload_persistence(),
        expected_merkle_rec,
        resolved.path_form_kind,
    )?;

    let provisional_backup_state = match params.replacement_policy {
        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
            ProvisionalBackupOutcome::NotApplicable
        }
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
            let (bak_disk_path, _, _) = staging_artifact_disk_path(
                params.root,
                &params.prior_staging_key,
                StagingArtifactRole::ProvisionalBackup,
            );
            if bak_disk_path.exists() {
                ProvisionalBackupOutcome::BackedUpPriorTarget
            } else {
                ProvisionalBackupOutcome::NoPriorTargetExisted
            }
        }
    };
    let verified_merkle = params.optional_merkle_root.or_else(|| {
        existing_record
            .optional_merkle_record
            .and_then(StoredMerkleRecord::to_product)
    });

    Ok(BlockingSuccess::AtomicWriteCommitted {
        staging_key: params.prior_staging_key,
        committed_byte_length: streamed_len,
        settlement_kind: FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched,
        provisional_backup_state,
        settled_output_custody: params.settled_output_custody,
        optional_verified_merkle_root: verified_merkle,
    })
}
