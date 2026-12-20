//! `FinalizeProvisionalWrite`, `CompensateProvisionalWrite`, and `RemoveScopedEntry` handlers for [`super::FilesystemPortSubstitute`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{FilesystemHolderScope, FilesystemOutputFormDescriptor};
use crate::error::{FilesystemPreCustodyDisposition, FilesystemStageErrorContext};
use crate::port::{
    CompensableRollbackMode, FilesystemEntryKind, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemOperationOutput, FilesystemOutput,
    FilesystemOutputParams, FilesystemPortCallPayload, FilesystemResumeOperationDirective,
    FilesystemTargetPathSpec, StagingArtifactRole,
};

use super::interface::SubstituteFilesystemMemberError;
use super::interface_substitute::{
    InternalInvokeReturn, ScopeVirtualTree, StoredCommittedEntry, StoredRegularFile,
};
use super::invoke_dir_and_read::commit_optional_single_use_token;
use super::invoke_validation::make_pre_custody_member_err;
use super::virtual_tree::{
    canonical_committed_segments, compute_content_integrity_digest, ensure_ancestor_directories,
    scrub_stored_payload,
};

pub(super) fn execute_finalize_provisional(
    tree: &mut ScopeVirtualTree,
    expected_output_form: FilesystemOutputFormDescriptor,
    stage_context: FilesystemStageErrorContext,
    payload: FilesystemPortCallPayload,
) -> InternalInvokeReturn {
    let target_path = payload.envelope.target_path().clone();
    let applied_permission = expected_output_form.applied_permission_form();
    let provisional_staging_key = match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(fresh) => match fresh.directive() {
            FilesystemFreshOperationDirective::FinalizeProvisional {
                provisional_staging_key,
            } => provisional_staging_key.clone(),
            FilesystemFreshOperationDirective::EnsureDirectory
            | FilesystemFreshOperationDirective::ReadEntry { .. }
            | FilesystemFreshOperationDirective::AtomicWrite
            | FilesystemFreshOperationDirective::CompensateProvisional { .. }
            | FilesystemFreshOperationDirective::RemoveEntry => {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                        expected: FilesystemEntryKind::RegularFile,
                        actual: FilesystemEntryKind::Directory,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
        },
        FilesystemInvocationEnvelope::ResumeByKey(resume) => match resume.directive() {
            FilesystemResumeOperationDirective::FinalizeProvisional {
                provisional_staging_key,
            } => provisional_staging_key.clone(),
            FilesystemResumeOperationDirective::EnsureDirectory
            | FilesystemResumeOperationDirective::AtomicWrite { .. }
            | FilesystemResumeOperationDirective::CompensateProvisional { .. }
            | FilesystemResumeOperationDirective::RemoveEntry => {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                        expected: FilesystemEntryKind::RegularFile,
                        actual: FilesystemEntryKind::Directory,
                    }),
                    None,
                ));
            }
        },
    };

    let bak_name = provisional_staging_key.provisional_backup_file_name();
    let retired_backup_file = match tree.provisional_backups.remove(bak_name) {
        Some(mut backup) => {
            scrub_stored_payload(&mut backup.payload);
            true
        }
        None => false,
    };

    if let FilesystemInvocationEnvelope::Fresh(fresh) = payload.envelope {
        let parts = fresh.into_parts();
        if let Err(err) = commit_optional_single_use_token(
            parts.optional_single_use_token,
            SingleUseCommitMode::DurableStoreCustody,
        ) {
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(err),
                None,
            ));
        }
    }

    FilesystemOutput::try_new(FilesystemOutputParams {
        output_form: expected_output_form,
        target_path,
        applied_permission,
        detail: FilesystemOperationOutput::ProvisionalWriteFinalized {
            provisional_staging_key,
            retired_backup_file,
        },
    })
    .map_err(|err| {
        make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(err),
            None,
        )
    })
}

pub(super) fn execute_compensate_provisional(
    tree: &mut ScopeVirtualTree,
    integrity_key: &SecretWrapper,
    expected_output_form: FilesystemOutputFormDescriptor,
    stage_context: FilesystemStageErrorContext,
    payload: FilesystemPortCallPayload,
) -> InternalInvokeReturn {
    let target_path = payload.envelope.target_path().clone();
    let applied_permission = expected_output_form.applied_permission_form();
    let is_resume = matches!(
        payload.envelope,
        FilesystemInvocationEnvelope::ResumeByKey(_)
    );
    let (provisional_staging_key, rollback_mode) = match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(fresh) => match fresh.directive() {
            FilesystemFreshOperationDirective::CompensateProvisional {
                provisional_staging_key,
                rollback_mode,
            } => (provisional_staging_key.clone(), *rollback_mode),
            FilesystemFreshOperationDirective::EnsureDirectory
            | FilesystemFreshOperationDirective::ReadEntry { .. }
            | FilesystemFreshOperationDirective::AtomicWrite
            | FilesystemFreshOperationDirective::FinalizeProvisional { .. }
            | FilesystemFreshOperationDirective::RemoveEntry => {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                        expected: FilesystemEntryKind::RegularFile,
                        actual: FilesystemEntryKind::Directory,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
        },
        FilesystemInvocationEnvelope::ResumeByKey(resume) => match resume.directive() {
            FilesystemResumeOperationDirective::CompensateProvisional {
                provisional_staging_key,
                rollback_mode,
            } => (provisional_staging_key.clone(), *rollback_mode),
            FilesystemResumeOperationDirective::EnsureDirectory
            | FilesystemResumeOperationDirective::AtomicWrite { .. }
            | FilesystemResumeOperationDirective::FinalizeProvisional { .. }
            | FilesystemResumeOperationDirective::RemoveEntry => {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                        expected: FilesystemEntryKind::RegularFile,
                        actual: FilesystemEntryKind::Directory,
                    }),
                    None,
                ));
            }
        },
    };

    let Some(segments) = canonical_committed_segments(&target_path) else {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                expected: FilesystemEntryKind::RegularFile,
                actual: FilesystemEntryKind::Directory,
            }),
            payload.into_recovered_inputs(),
        ));
    };

    let bak_name = provisional_staging_key.provisional_backup_file_name();
    let restored_or_removed = match rollback_mode {
        CompensableRollbackMode::RestoreProvisionalBackup => {
            if let Some(backup) = tree.provisional_backups.remove(bak_name) {
                ensure_ancestor_directories(tree, &segments);
                let restored_file = StoredRegularFile {
                    permission: backup.permission,
                    payload: backup.payload,
                    optional_merkle_root: backup.optional_merkle_root,
                    integrity_digest: backup.integrity_digest,
                    corrupted_integrity: false,
                };
                if let Some(StoredCommittedEntry::RegularFile(mut replaced)) = tree
                    .committed_entries
                    .insert(segments, StoredCommittedEntry::RegularFile(restored_file))
                {
                    scrub_stored_payload(&mut replaced.payload);
                }
                true
            } else if is_resume
                && let Some(StoredCommittedEntry::RegularFile(existing)) =
                    tree.committed_entries.get(&segments)
                && !existing.corrupted_integrity
                && existing.permission == applied_permission
                && compute_content_integrity_digest(integrity_key, &existing.payload)
                    == existing.integrity_digest
            {
                false
            } else {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(
                        SubstituteFilesystemMemberError::MissingProvisionalBackupForRestore {
                            provisional_staging_key,
                        },
                    ),
                    payload.into_recovered_inputs(),
                ));
            }
        }
        CompensableRollbackMode::RemoveNewlyCreatedTarget => {
            if let Some(mut backup) = tree.provisional_backups.remove(bak_name) {
                scrub_stored_payload(&mut backup.payload);
            }
            match tree.committed_entries.remove(&segments) {
                Some(StoredCommittedEntry::RegularFile(mut removed)) => {
                    scrub_stored_payload(&mut removed.payload);
                    true
                }
                Some(dir @ StoredCommittedEntry::Directory { .. }) => {
                    tree.committed_entries.insert(segments, dir);
                    return Err(make_pre_custody_member_err(
                        stage_context,
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                            expected: FilesystemEntryKind::RegularFile,
                            actual: FilesystemEntryKind::Directory,
                        }),
                        payload.into_recovered_inputs(),
                    ));
                }
                None => false,
            }
        }
    };

    if let FilesystemInvocationEnvelope::Fresh(fresh) = payload.envelope {
        let parts = fresh.into_parts();
        if let Err(err) = commit_optional_single_use_token(
            parts.optional_single_use_token,
            SingleUseCommitMode::DurableStoreCustody,
        ) {
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(err),
                None,
            ));
        }
    }

    FilesystemOutput::try_new(FilesystemOutputParams {
        output_form: expected_output_form,
        target_path,
        applied_permission,
        detail: FilesystemOperationOutput::ProvisionalWriteCompensated {
            provisional_staging_key,
            rollback_mode,
            restored_or_removed,
        },
    })
    .map_err(|err| {
        make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(err),
            None,
        )
    })
}

pub(super) fn execute_remove_scoped_entry(
    tree: &mut ScopeVirtualTree,
    holder_scope: FilesystemHolderScope,
    expected_output_form: FilesystemOutputFormDescriptor,
    stage_context: FilesystemStageErrorContext,
    payload: FilesystemPortCallPayload,
) -> InternalInvokeReturn {
    let target_path = payload.envelope.target_path().clone();
    let applied_permission = expected_output_form.applied_permission_form();

    let existed_prior_to_removal = match target_path.spec() {
        FilesystemTargetPathSpec::SameVolumeStagingTemp {
            staging_key,
            artifact_role,
            ..
        } => match artifact_role {
            StagingArtifactRole::StagingTemp => {
                let name = staging_key.staging_temp_file_name();
                match tree.staging_temps.remove(name) {
                    Some(mut artifact) => {
                        scrub_stored_payload(&mut artifact.payload);
                        true
                    }
                    None => false,
                }
            }
            StagingArtifactRole::ProvisionalBackup => {
                let name = staging_key.provisional_backup_file_name();
                match tree.provisional_backups.remove(name) {
                    Some(mut artifact) => {
                        scrub_stored_payload(&mut artifact.payload);
                        true
                    }
                    None => false,
                }
            }
        },
        FilesystemTargetPathSpec::RootDirectory { .. }
        | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
        | FilesystemTargetPathSpec::IdentityPartitioned { .. }
        | FilesystemTargetPathSpec::ContentAddressedMerkle { .. } => {
            let Some(segments) = canonical_committed_segments(&target_path) else {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                        expected: FilesystemEntryKind::RegularFile,
                        actual: FilesystemEntryKind::Directory,
                    }),
                    payload.into_recovered_inputs(),
                ));
            };
            match tree.committed_entries.get(&segments) {
                None => false,
                Some(StoredCommittedEntry::RegularFile(_)) => {
                    if let Some(StoredCommittedEntry::RegularFile(mut removed)) =
                        tree.committed_entries.remove(&segments)
                    {
                        scrub_stored_payload(&mut removed.payload);
                    }
                    true
                }
                Some(StoredCommittedEntry::Directory { .. }) => {
                    let has_children = tree
                        .committed_entries
                        .keys()
                        .any(|other| other.len() > segments.len() && other.starts_with(&segments));
                    if has_children {
                        return Err(make_pre_custody_member_err(
                            stage_context,
                            FilesystemPreCustodyDisposition::ValueRefusal,
                            Box::new(
                                SubstituteFilesystemMemberError::NonEmptyDirectoryRemovalRefused {
                                    holder_scope,
                                },
                            ),
                            payload.into_recovered_inputs(),
                        ));
                    }
                    tree.committed_entries.remove(&segments);
                    true
                }
            }
        }
    };

    if let FilesystemInvocationEnvelope::Fresh(fresh) = payload.envelope {
        let parts = fresh.into_parts();
        if let Err(err) = commit_optional_single_use_token(
            parts.optional_single_use_token,
            SingleUseCommitMode::DurableStoreCustody,
        ) {
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(err),
                None,
            ));
        }
    }

    FilesystemOutput::try_new(FilesystemOutputParams {
        output_form: expected_output_form,
        target_path,
        applied_permission,
        detail: FilesystemOperationOutput::ScopedEntryRemoved {
            existed_prior_to_removal,
        },
    })
    .map_err(|err| {
        make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(err),
            None,
        )
    })
}
