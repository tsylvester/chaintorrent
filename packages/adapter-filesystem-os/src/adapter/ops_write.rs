//! Off-executor blocking implementation of `Fresh` `AtomicTempThenRenameWrite` and shared write helpers for [`super`].

use std::fs::File;
use std::io::Write;
use std::path::Path;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, FilesystemPathFormKind,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PayloadPersistenceClass, PayloadPersistenceKind,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};
use filesystem_port::port::{
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemTargetPath,
    ProvisionalBackupOutcome, StagingArtifactRole,
};
use protocol_products::merkle_commitment::MerkleRootProduct;
use zeroize::Zeroizing;

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase};
use crate::settings::SAME_VOLUME_STAGING_DIR_NAME;

use super::blocking_types::{BlockingFailure, BlockingOpReturn, BlockingSuccess, MutationGate};
use super::fs_path::{
    ConfinementCheckParams, is_symlink_or_reparse_point, map_io_error, resolve_target_path,
    staging_artifact_disk_path, verify_confinement_chain,
};
use super::fs_perms::{
    apply_file_permission, create_exclusive_dir_chain, make_file_writable_for_replace_or_scrub,
    open_private_write_file, sync_parent_directory, verify_file_permission,
};
use super::integrity::{
    StreamDigestParams, compute_reader_integrity_digest, compute_slice_integrity_digest,
};
use super::interface::OS_FILESYSTEM_METADATA_SCHEMA_VERSION;
use super::metadata::{
    EntryMetadataRecord, StoredMerkleRecord, read_entry_metadata, remove_entry_metadata,
    write_entry_metadata,
};

pub(super) fn persistence_parts(
    class: PayloadPersistenceClass,
) -> (PayloadPersistenceKind, Option<SecretFormDescriptor>) {
    match class {
        PayloadPersistenceClass::PublicOrAtRestCiphertext => {
            (PayloadPersistenceKind::PublicOrAtRestCiphertext, None)
        }
        PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => (
            PayloadPersistenceKind::CustodyProtectedSecret,
            Some(secret_form),
        ),
    }
}

pub(super) fn integrity_mismatch_detail(
    path_form_kind: FilesystemPathFormKind,
) -> OsFilesystemFailureDetail {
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

pub(super) fn capture_provisional_backup(
    root: &Path,
    target_disk_path: &Path,
    target_logical_key: &str,
    staging_key: &StagingTempKeyDescriptor,
    fallback_permission: PrincipalPermissionFormDescriptor,
) -> Result<ProvisionalBackupOutcome, BlockingFailure> {
    let prior_meta = match std::fs::symlink_metadata(target_disk_path) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ProvisionalBackupOutcome::NoPriorTargetExisted);
        }
        Err(io_err) => {
            return Err(BlockingFailure::ambiguous_in_flight(map_io_error(
                OsFilesystemPhase::ProvisionalBackup,
                &io_err,
            )));
        }
    };
    if !prior_meta.is_file() {
        return Err(BlockingFailure::ambiguous_in_flight(
            OsFilesystemFailureDetail::UnexpectedEntryKind {
                expected_kind: FilesystemEntryKind::RegularFile,
                phase: OsFilesystemPhase::ProvisionalBackup,
            },
        ));
    }

    let (bak_disk_path, bak_logical_key, _) =
        staging_artifact_disk_path(root, staging_key, StagingArtifactRole::ProvisionalBackup);
    let staging_dir = [String::from(SAME_VOLUME_STAGING_DIR_NAME)];
    let _ = create_exclusive_dir_chain(root, &staging_dir, OsFilesystemPhase::ProvisionalBackup)
        .map_err(BlockingFailure::ambiguous_in_flight)?;

    let mut prior_file = File::open(target_disk_path).map_err(|io_err| {
        BlockingFailure::ambiguous_in_flight(map_io_error(
            OsFilesystemPhase::ProvisionalBackup,
            &io_err,
        ))
    })?;
    let mut prior_bytes = Zeroizing::new(Vec::new());
    let (prior_len, prior_digest) = compute_reader_integrity_digest(
        &mut prior_file,
        StreamDigestParams {
            phase: OsFilesystemPhase::ProvisionalBackup,
            max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        },
        Some(&mut prior_bytes),
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?;

    if bak_disk_path.exists() {
        make_file_writable_for_replace_or_scrub(
            &bak_disk_path,
            OsFilesystemPhase::ProvisionalBackup,
        )
        .map_err(BlockingFailure::ambiguous_in_flight)?;
    }
    let mut bak_file =
        open_private_write_file(&bak_disk_path, OsFilesystemPhase::ProvisionalBackup)
            .map_err(BlockingFailure::ambiguous_in_flight)?;
    bak_file
        .write_all(&prior_bytes)
        .and_then(|()| bak_file.sync_all())
        .map_err(|io_err| {
            BlockingFailure::ambiguous_in_flight(map_io_error(
                OsFilesystemPhase::ProvisionalBackup,
                &io_err,
            ))
        })?;
    drop(bak_file);

    let prior_record = read_entry_metadata(
        root,
        target_logical_key,
        OsFilesystemPhase::ProvisionalBackup,
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?
    .unwrap_or(EntryMetadataRecord {
        schema_version: OS_FILESYSTEM_METADATA_SCHEMA_VERSION,
        entry_kind: FilesystemEntryKind::RegularFile,
        byte_length: prior_len,
        integrity_digest: prior_digest,
        permission_form: fallback_permission,
        persistence_kind: PayloadPersistenceKind::PublicOrAtRestCiphertext,
        optional_secret_form: None,
        optional_merkle_record: None,
        permission_widened: false,
    });
    apply_file_permission(
        &bak_disk_path,
        prior_record.permission_form,
        OsFilesystemPhase::ProvisionalBackup,
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?;
    write_entry_metadata(
        root,
        &bak_logical_key,
        &prior_record,
        OsFilesystemPhase::ProvisionalBackup,
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?;
    Ok(ProvisionalBackupOutcome::BackedUpPriorTarget)
}

pub(super) fn verify_existing_matches_record(
    root: &Path,
    target_disk_path: &Path,
    target_logical_key: &str,
    expected_record: &EntryMetadataRecord,
    max_bytes: u64,
) -> Result<bool, BlockingFailure> {
    let existing_meta = std::fs::symlink_metadata(target_disk_path).map_err(|io_err| {
        BlockingFailure::pre_effect(map_io_error(OsFilesystemPhase::EntryRead, &io_err))
    })?;
    let Some(existing_rec) =
        read_entry_metadata(root, target_logical_key, OsFilesystemPhase::EntryRead)
            .map_err(BlockingFailure::value_refusal)?
    else {
        return Ok(false);
    };
    if verify_file_permission(
        root,
        &existing_meta,
        expected_record.permission_form,
        Some(&existing_rec),
    )
    .is_err()
    {
        return Ok(false);
    }
    if existing_rec.byte_length != expected_record.byte_length
        || existing_rec.integrity_digest != expected_record.integrity_digest
        || existing_rec.persistence_kind != expected_record.persistence_kind
        || existing_rec.optional_secret_form != expected_record.optional_secret_form
        || existing_rec.optional_merkle_record != expected_record.optional_merkle_record
    {
        return Ok(false);
    }
    let mut existing_file = File::open(target_disk_path).map_err(|io_err| {
        BlockingFailure::pre_effect(map_io_error(OsFilesystemPhase::EntryRead, &io_err))
    })?;
    let (actual_len, actual_digest) = compute_reader_integrity_digest(
        &mut existing_file,
        StreamDigestParams {
            phase: OsFilesystemPhase::EntryRead,
            max_bytes,
        },
        None,
    )
    .map_err(BlockingFailure::value_refusal)?;
    Ok(actual_len == expected_record.byte_length
        && actual_digest == expected_record.integrity_digest)
}

pub(super) struct FreshAtomicWriteBlockingParams<'a> {
    pub(super) root: &'a Path,
    pub(super) target_path: &'a FilesystemTargetPath,
    pub(super) principal_permission: PrincipalPermissionFormDescriptor,
    pub(super) staging_key: StagingTempKeyDescriptor,
    pub(super) write_form: AtomicWriteFormDescriptor,
    pub(super) payload_bytes: Zeroizing<Vec<u8>>,
    pub(super) optional_merkle_root: Option<MerkleRootProduct>,
    pub(super) gate: &'a MutationGate,
    pub(super) deadline_millis: u64,
}

pub(super) fn execute_fresh_atomic_write(
    params: FreshAtomicWriteBlockingParams<'_>,
) -> BlockingOpReturn {
    let resolved = resolve_target_path(params.root, params.target_path)
        .map_err(BlockingFailure::value_refusal)?;
    if resolved.is_root_directory {
        return Err(BlockingFailure::value_refusal(
            OsFilesystemFailureDetail::UnexpectedEntryKind {
                expected_kind: FilesystemEntryKind::RegularFile,
                phase: OsFilesystemPhase::AtomicRename,
            },
        ));
    }
    let (tmp_disk_path, tmp_logical_key, tmp_file_name) = staging_artifact_disk_path(
        params.root,
        &params.staging_key,
        StagingArtifactRole::StagingTemp,
    );
    let optional_backup_file_name = match params.write_form.replacement_policy() {
        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => None,
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
            Some(params.staging_key.provisional_backup_file_name())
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

    let payload_len = u64::try_from(params.payload_bytes.len()).unwrap_or(u64::MAX);
    let incoming_digest = compute_slice_integrity_digest(&params.payload_bytes)
        .map_err(BlockingFailure::value_refusal)?;
    let (persistence_kind, optional_secret_form) =
        persistence_parts(params.write_form.payload_persistence());
    let optional_merkle_record = match &params.optional_merkle_root {
        Some(product) => {
            StoredMerkleRecord::from_product(product).map_err(BlockingFailure::value_refusal)?
        }
        None => None,
    };
    let expected_record = EntryMetadataRecord {
        schema_version: OS_FILESYSTEM_METADATA_SCHEMA_VERSION,
        entry_kind: FilesystemEntryKind::RegularFile,
        byte_length: payload_len,
        integrity_digest: incoming_digest,
        permission_form: params.principal_permission,
        persistence_kind,
        optional_secret_form,
        optional_merkle_record,
        permission_widened: false,
    };

    if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved.disk_path) {
        if is_symlink_or_reparse_point(&existing_meta) {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::SymlinkOrReparsePoint {
                    path_form_kind: resolved.path_form_kind,
                    phase: OsFilesystemPhase::AtomicRename,
                },
            ));
        }
        if existing_meta.is_dir() {
            return Err(BlockingFailure::value_refusal(
                OsFilesystemFailureDetail::UnexpectedEntryKind {
                    expected_kind: FilesystemEntryKind::RegularFile,
                    phase: OsFilesystemPhase::AtomicRename,
                },
            ));
        }
        if params.write_form.replacement_policy()
            == AtomicTargetReplacementPolicy::CreateOrIdempotentMatch
        {
            let identical = verify_existing_matches_record(
                params.root,
                &resolved.disk_path,
                &resolved.logical_key,
                &expected_record,
                params.write_form.max_payload_bytes(),
            )?;
            if !identical {
                return Err(BlockingFailure::value_refusal(
                    OsFilesystemFailureDetail::IdempotentTargetContentMismatch {
                        path_form_kind: resolved.path_form_kind,
                    },
                ));
            }
            return Ok(BlockingSuccess::AtomicWriteCommitted {
                staging_key: params.staging_key,
                committed_byte_length: payload_len,
                settlement_kind: FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched,
                provisional_backup_state: ProvisionalBackupOutcome::NotApplicable,
                settled_output_custody: params.write_form.settled_output_custody(),
                optional_verified_merkle_root: params.optional_merkle_root,
            });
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

    let staging_dir = [String::from(SAME_VOLUME_STAGING_DIR_NAME)];
    let _ = create_exclusive_dir_chain(params.root, &staging_dir, OsFilesystemPhase::StagingWrite)
        .map_err(BlockingFailure::ambiguous_in_flight)?;
    let parent_count = resolved.relative_components.len().saturating_sub(1);
    let _ = create_exclusive_dir_chain(
        params.root,
        &resolved.relative_components[..parent_count],
        OsFilesystemPhase::DirectoryCreation,
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?;

    if tmp_disk_path.exists() {
        make_file_writable_for_replace_or_scrub(&tmp_disk_path, OsFilesystemPhase::StagingWrite)
            .map_err(BlockingFailure::ambiguous_in_flight)?;
    }
    let mut tmp_file = open_private_write_file(&tmp_disk_path, OsFilesystemPhase::StagingWrite)
        .map_err(BlockingFailure::ambiguous_in_flight)?;
    tmp_file
        .write_all(&params.payload_bytes)
        .map_err(|io_err| {
            BlockingFailure::ambiguous_in_flight(map_io_error(
                OsFilesystemPhase::StagingWrite,
                &io_err,
            ))
        })?;
    tmp_file.sync_all().map_err(|io_err| {
        BlockingFailure::ambiguous_in_flight(map_io_error(OsFilesystemPhase::StagingSync, &io_err))
    })?;
    drop(tmp_file);

    apply_file_permission(
        &tmp_disk_path,
        params.principal_permission,
        OsFilesystemPhase::StagingSync,
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?;
    write_entry_metadata(
        params.root,
        &tmp_logical_key,
        &expected_record,
        OsFilesystemPhase::StagingSync,
    )
    .map_err(BlockingFailure::ambiguous_in_flight)?;

    let provisional_backup_state = match params.write_form.replacement_policy() {
        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
            ProvisionalBackupOutcome::NotApplicable
        }
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap => capture_provisional_backup(
            params.root,
            &resolved.disk_path,
            &resolved.logical_key,
            &params.staging_key,
            params.principal_permission,
        )?,
    };

    if resolved.disk_path.exists() {
        make_file_writable_for_replace_or_scrub(
            &resolved.disk_path,
            OsFilesystemPhase::AtomicRename,
        )
        .map_err(BlockingFailure::ambiguous_in_flight)?;
    }
    std::fs::rename(&tmp_disk_path, &resolved.disk_path).map_err(|io_err| {
        BlockingFailure::ambiguous_in_flight(map_io_error(OsFilesystemPhase::AtomicRename, &io_err))
    })?;

    sync_parent_directory(&resolved.disk_path).map_err(BlockingFailure::settled_post_effect)?;
    write_entry_metadata(
        params.root,
        &resolved.logical_key,
        &expected_record,
        OsFilesystemPhase::ParentDirectorySync,
    )
    .map_err(BlockingFailure::settled_post_effect)?;
    let _ = remove_entry_metadata(
        params.root,
        &tmp_logical_key,
        OsFilesystemPhase::ParentDirectorySync,
    );

    Ok(BlockingSuccess::AtomicWriteCommitted {
        staging_key: params.staging_key,
        committed_byte_length: payload_len,
        settlement_kind: FilesystemAtomicWriteSettlement::StagedAndRenamed,
        provisional_backup_state,
        settled_output_custody: params.write_form.settled_output_custody(),
        optional_verified_merkle_root: params.optional_merkle_root,
    })
}
