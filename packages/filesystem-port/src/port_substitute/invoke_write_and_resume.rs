//! `ResumeByKey` `AtomicTempThenRenameWrite` handler for [`super::FilesystemPortSubstitute`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitReceipt};

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemOutputFormDescriptor, FilesystemStagePlanParams,
};
use crate::error::{FilesystemPreCustodyDisposition, FilesystemStageErrorContext};
use crate::port::{
    FilesystemAtomicWriteOutcome, FilesystemAtomicWriteOutcomeParams,
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemOperationOutput,
    FilesystemOutput, FilesystemOutputParams, FilesystemResumeInput,
    FilesystemResumeOperationDirective, ProvisionalBackupOutcome,
};

use super::interface::SubstituteFilesystemMemberError;
use super::interface_substitute::{
    InternalInvokeReturn, ScopeVirtualTree, StoredCommittedEntry, StoredRegularFile,
    StoredStagingArtifact,
};
use super::invoke_validation::make_pre_custody_member_err;
use super::invoke_write_fresh::{payload_matches_persistence_class, payloads_match};
use super::virtual_tree::{
    canonical_committed_segments, compute_content_integrity_digest, ensure_ancestor_directories,
    scrub_stored_payload, stored_payload_byte_len,
};

pub(super) fn execute_resume_atomic_write(
    tree: &mut ScopeVirtualTree,
    integrity_key: &SecretWrapper,
    plan_params: &FilesystemStagePlanParams,
    expected_output_form: FilesystemOutputFormDescriptor,
    stage_context: FilesystemStageErrorContext,
    resume: FilesystemResumeInput,
) -> InternalInvokeReturn {
    let holder_scope = stage_context.holder_scope();
    let (prior_staging_key, replacement_policy, settled_output_custody, optional_expected_bytes) =
        match resume.directive() {
            FilesystemResumeOperationDirective::AtomicWrite {
                prior_staging_key,
                replacement_policy,
                settled_output_custody,
                optional_expected_byte_length,
            } => (
                prior_staging_key.clone(),
                *replacement_policy,
                *settled_output_custody,
                *optional_expected_byte_length,
            ),
            FilesystemResumeOperationDirective::EnsureDirectory
            | FilesystemResumeOperationDirective::FinalizeProvisional { .. }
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
        };

    let Some(write_form) = plan_params.expected_input_forms().atomic_write_form() else {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                expected: FilesystemEntryKind::RegularFile,
                actual: FilesystemEntryKind::Directory,
            }),
            None,
        ));
    };

    let target_path = resume.target_path().clone();
    let applied_permission = resume.principal_permission();
    let expected_merkle = resume.optional_merkle_root().cloned();
    let Some(segments) = canonical_committed_segments(&target_path) else {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                expected: FilesystemEntryKind::RegularFile,
                actual: FilesystemEntryKind::Directory,
            }),
            None,
        ));
    };

    let optional_single_use_commit_receipt = if settled_output_custody.is_single_use() {
        plan_params
            .expected_input_forms()
            .single_use_input_form()
            .map(|form_descriptor| SingleUseCommitReceipt {
                form_descriptor,
                commit_mode: SingleUseCommitMode::DurableStoreCustody,
            })
    } else {
        None
    };

    let tmp_name = prior_staging_key.staging_temp_file_name().to_owned();
    if let Some(staged_ref) = tree.staging_temps.get(&tmp_name) {
        let staged_len = stored_payload_byte_len(&staged_ref.payload);
        let recomputed = compute_content_integrity_digest(integrity_key, &staged_ref.payload);
        let valid_tmp = !staged_ref.corrupted_partial
            && staged_len <= write_form.max_payload_bytes()
            && staged_len <= plan_params.max_io_bytes()
            && optional_expected_bytes.is_none_or(|exp| exp == staged_len)
            && staged_ref.permission == applied_permission
            && recomputed == staged_ref.integrity_digest
            && payload_matches_persistence_class(
                &staged_ref.payload,
                write_form.payload_persistence(),
            )
            && (expected_merkle.is_none() || staged_ref.optional_merkle_root == expected_merkle);
        if !valid_tmp {
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(
                    SubstituteFilesystemMemberError::CorruptedOrMismatchedStagedTemp {
                        staging_key: prior_staging_key,
                    },
                ),
                None,
            ));
        }

        if let Some(existing) = tree.committed_entries.get(&segments) {
            match existing {
                StoredCommittedEntry::Directory { .. } => {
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
                StoredCommittedEntry::RegularFile(existing_file)
                    if replacement_policy
                        == AtomicTargetReplacementPolicy::CreateOrIdempotentMatch =>
                {
                    let matches_staged = !existing_file.corrupted_integrity
                        && existing_file.permission == staged_ref.permission
                        && existing_file.integrity_digest == staged_ref.integrity_digest
                        && payloads_match(&existing_file.payload, &staged_ref.payload)
                        && existing_file.optional_merkle_root == staged_ref.optional_merkle_root;
                    if !matches_staged {
                        return Err(make_pre_custody_member_err(
                            stage_context,
                            FilesystemPreCustodyDisposition::ValueRefusal,
                            Box::new(
                                SubstituteFilesystemMemberError::ImmutableTargetAlreadyOccupied {
                                    holder_scope,
                                },
                            ),
                            None,
                        ));
                    }
                }
                StoredCommittedEntry::RegularFile(_) => {}
            }
        }

        let Some(staged) = tree.staging_temps.remove(&tmp_name) else {
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(
                    SubstituteFilesystemMemberError::MissingStagedTempAndCommittedTargetOnResume {
                        staging_key: prior_staging_key,
                    },
                ),
                None,
            ));
        };

        ensure_ancestor_directories(tree, &segments);
        let provisional_backup_state = match replacement_policy {
            AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
                ProvisionalBackupOutcome::NotApplicable
            }
            AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
                if let Some(StoredCommittedEntry::RegularFile(prior_file)) =
                    tree.committed_entries.remove(&segments)
                {
                    let bak_name = prior_staging_key.provisional_backup_file_name().to_owned();
                    let backup = StoredStagingArtifact {
                        permission: prior_file.permission,
                        payload: prior_file.payload,
                        optional_merkle_root: prior_file.optional_merkle_root,
                        integrity_digest: prior_file.integrity_digest,
                        corrupted_partial: false,
                    };
                    if let Some(mut old_bak) = tree.provisional_backups.insert(bak_name, backup) {
                        scrub_stored_payload(&mut old_bak.payload);
                    }
                    ProvisionalBackupOutcome::BackedUpPriorTarget
                } else {
                    ProvisionalBackupOutcome::NoPriorTargetExisted
                }
            }
        };

        let verified_merkle = expected_merkle.or(staged.optional_merkle_root);
        let committed_file = StoredRegularFile {
            permission: staged.permission,
            payload: staged.payload,
            optional_merkle_root: verified_merkle.clone(),
            integrity_digest: staged.integrity_digest,
            corrupted_integrity: false,
        };
        if let Some(StoredCommittedEntry::RegularFile(mut replaced)) = tree
            .committed_entries
            .insert(segments, StoredCommittedEntry::RegularFile(committed_file))
        {
            scrub_stored_payload(&mut replaced.payload);
        }

        let outcome = FilesystemAtomicWriteOutcome::try_new(FilesystemAtomicWriteOutcomeParams {
            staging_key: prior_staging_key,
            committed_byte_length: staged_len,
            settlement_kind: FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume,
            provisional_backup_state,
            settled_output_custody,
            optional_verified_merkle_root: verified_merkle,
            optional_single_use_commit_receipt,
        })
        .map_err(|err| {
            make_pre_custody_member_err(
                stage_context.clone(),
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(err),
                None,
            )
        })?;

        return FilesystemOutput::try_new(FilesystemOutputParams {
            output_form: expected_output_form,
            target_path,
            applied_permission,
            detail: FilesystemOperationOutput::AtomicWriteCommitted(outcome),
        })
        .map_err(|err| {
            make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(err),
                None,
            )
        });
    }

    // `.tmp` is absent; check committed target for convergence.
    match tree.committed_entries.get(&segments) {
        None => Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(
                SubstituteFilesystemMemberError::MissingStagedTempAndCommittedTargetOnResume {
                    staging_key: prior_staging_key,
                },
            ),
            None,
        )),
        Some(StoredCommittedEntry::Directory { .. }) => Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(
                SubstituteFilesystemMemberError::TargetStateDisagreesOnResume { holder_scope },
            ),
            None,
        )),
        Some(StoredCommittedEntry::RegularFile(existing)) => {
            let existing_len = stored_payload_byte_len(&existing.payload);
            let recomputed = compute_content_integrity_digest(integrity_key, &existing.payload);
            let valid_existing = !existing.corrupted_integrity
                && existing.permission == applied_permission
                && existing_len <= plan_params.max_io_bytes()
                && existing_len <= write_form.max_payload_bytes()
                && optional_expected_bytes.is_none_or(|exp| exp == existing_len)
                && recomputed == existing.integrity_digest
                && payload_matches_persistence_class(
                    &existing.payload,
                    write_form.payload_persistence(),
                )
                && (expected_merkle.is_none() || existing.optional_merkle_root == expected_merkle);
            if !valid_existing {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(
                        SubstituteFilesystemMemberError::TargetStateDisagreesOnResume {
                            holder_scope,
                        },
                    ),
                    None,
                ));
            }

            let provisional_backup_state = match replacement_policy {
                AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
                    ProvisionalBackupOutcome::NotApplicable
                }
                AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
                    if tree
                        .provisional_backups
                        .contains_key(prior_staging_key.provisional_backup_file_name())
                    {
                        ProvisionalBackupOutcome::BackedUpPriorTarget
                    } else {
                        ProvisionalBackupOutcome::NoPriorTargetExisted
                    }
                }
            };
            let verified_merkle = expected_merkle.or_else(|| existing.optional_merkle_root.clone());

            let outcome =
                FilesystemAtomicWriteOutcome::try_new(FilesystemAtomicWriteOutcomeParams {
                    staging_key: prior_staging_key,
                    committed_byte_length: existing_len,
                    settlement_kind:
                        FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched,
                    provisional_backup_state,
                    settled_output_custody,
                    optional_verified_merkle_root: verified_merkle,
                    optional_single_use_commit_receipt,
                })
                .map_err(|err| {
                    make_pre_custody_member_err(
                        stage_context.clone(),
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        Box::new(err),
                        None,
                    )
                })?;

            FilesystemOutput::try_new(FilesystemOutputParams {
                output_form: expected_output_form,
                target_path,
                applied_permission,
                detail: FilesystemOperationOutput::AtomicWriteCommitted(outcome),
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
    }
}
