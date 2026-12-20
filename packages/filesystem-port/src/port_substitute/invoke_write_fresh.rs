//! `Fresh` `AtomicTempThenRenameWrite` handler and shared payload-matching helpers for [`super::FilesystemPortSubstitute`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemOutputFormDescriptor, PayloadPersistenceClass,
    StagingTempKeyDescriptor,
};
use crate::error::{
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition, FilesystemStageErrorContext,
};
use crate::port::{
    FilesystemAtomicWriteOutcome, FilesystemAtomicWriteOutcomeParams,
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemFreshInput,
    FilesystemOperationOutput, FilesystemOutput, FilesystemOutputParams, FilesystemWriteContent,
    ProvisionalBackupOutcome,
};

use super::interface::{
    FilesystemSubstituteState, SUBSTITUTE_PARTIAL_STAGING_TRUNCATED_BYTES,
    SubstituteFilesystemMemberError,
};
use super::interface_substitute::{
    InternalInvokeReturn, ScopeVirtualTree, StoredCommittedEntry, StoredFilePayload,
    StoredRegularFile, StoredStagingArtifact,
};
use super::invoke_dir_and_read::commit_optional_single_use_token;
use super::invoke_validation::{make_post_custody_member_err, make_pre_custody_member_err};
use super::virtual_tree::{
    canonical_committed_segments, compute_content_integrity_digest, ensure_ancestor_directories,
    scrub_stored_payload, stored_payload_byte_len,
};

pub(super) fn payloads_match(left: &StoredFilePayload, right: &StoredFilePayload) -> bool {
    match (left, right) {
        (
            StoredFilePayload::PublicOrAtRestCiphertext(a),
            StoredFilePayload::PublicOrAtRestCiphertext(b),
        ) => a == b,
        (
            StoredFilePayload::CustodyProtectedSecret(a),
            StoredFilePayload::CustodyProtectedSecret(b),
        ) => a == b,
        (
            StoredFilePayload::PublicOrAtRestCiphertext(_),
            StoredFilePayload::CustodyProtectedSecret(_),
        )
        | (
            StoredFilePayload::CustodyProtectedSecret(_),
            StoredFilePayload::PublicOrAtRestCiphertext(_),
        ) => false,
    }
}

pub(super) fn payload_matches_persistence_class(
    payload: &StoredFilePayload,
    persistence: PayloadPersistenceClass,
) -> bool {
    match (payload, persistence) {
        (
            StoredFilePayload::PublicOrAtRestCiphertext(_),
            PayloadPersistenceClass::PublicOrAtRestCiphertext,
        ) => true,
        (
            StoredFilePayload::CustodyProtectedSecret(secret),
            PayloadPersistenceClass::CustodyProtectedSecret { secret_form },
        ) => secret.form_descriptor() == secret_form,
        (
            StoredFilePayload::PublicOrAtRestCiphertext(_),
            PayloadPersistenceClass::CustodyProtectedSecret { .. },
        )
        | (
            StoredFilePayload::CustodyProtectedSecret(_),
            PayloadPersistenceClass::PublicOrAtRestCiphertext,
        ) => false,
    }
}

pub(super) fn execute_fresh_atomic_write(
    tree: &mut ScopeVirtualTree,
    integrity_key: &SecretWrapper,
    active_state: FilesystemSubstituteState,
    expected_output_form: FilesystemOutputFormDescriptor,
    staging_key_opt: Option<StagingTempKeyDescriptor>,
    stage_context: FilesystemStageErrorContext,
    fresh: FilesystemFreshInput,
) -> InternalInvokeReturn {
    let holder_scope = stage_context.holder_scope();
    let Some(staging_key) = staging_key_opt else {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                expected: FilesystemEntryKind::RegularFile,
                actual: FilesystemEntryKind::Directory,
            }),
            fresh.into_recovered_inputs(),
        ));
    };

    let Some(segments) = canonical_committed_segments(fresh.target_path()) else {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                expected: FilesystemEntryKind::RegularFile,
                actual: FilesystemEntryKind::Directory,
            }),
            fresh.into_recovered_inputs(),
        ));
    };

    if segments.is_empty() {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                expected: FilesystemEntryKind::RegularFile,
                actual: FilesystemEntryKind::Directory,
            }),
            fresh.into_recovered_inputs(),
        ));
    }

    let Some(write_payload_ref) = fresh.optional_write_payload() else {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                expected: FilesystemEntryKind::RegularFile,
                actual: FilesystemEntryKind::Directory,
            }),
            fresh.into_recovered_inputs(),
        ));
    };

    let write_form = write_payload_ref.write_form();
    let replacement_policy = write_form.replacement_policy();
    let settled_output_custody = write_form.settled_output_custody();
    let applied_permission = fresh.principal_permission();
    let incoming_stored_ref = match write_payload_ref.content() {
        FilesystemWriteContent::PublicOrAtRestCiphertext(bytes) => {
            StoredFilePayload::PublicOrAtRestCiphertext(bytes.clone())
        }
        FilesystemWriteContent::CustodyProtectedSecret(secret) => {
            StoredFilePayload::CustodyProtectedSecret(secret.clone())
        }
    };
    let incoming_digest = compute_content_integrity_digest(integrity_key, &incoming_stored_ref);
    let incoming_byte_length = stored_payload_byte_len(&incoming_stored_ref);
    let incoming_merkle = fresh.optional_merkle_root().cloned();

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
                    fresh.into_recovered_inputs(),
                ));
            }
            StoredCommittedEntry::RegularFile(existing_file) => {
                if replacement_policy == AtomicTargetReplacementPolicy::CreateOrIdempotentMatch {
                    let identical = !existing_file.corrupted_integrity
                        && existing_file.permission == applied_permission
                        && existing_file.integrity_digest == incoming_digest
                        && payloads_match(&existing_file.payload, &incoming_stored_ref)
                        && existing_file.optional_merkle_root == incoming_merkle;
                    if !identical {
                        return Err(make_pre_custody_member_err(
                            stage_context,
                            FilesystemPreCustodyDisposition::ValueRefusal,
                            Box::new(
                                SubstituteFilesystemMemberError::ImmutableTargetAlreadyOccupied {
                                    holder_scope,
                                },
                            ),
                            fresh.into_recovered_inputs(),
                        ));
                    }
                    let parts = fresh.into_parts();
                    let optional_single_use_commit_receipt = match commit_optional_single_use_token(
                        parts.optional_single_use_token,
                        SingleUseCommitMode::DurableStoreCustody,
                    ) {
                        Ok(receipt) => receipt,
                        Err(err) => {
                            return Err(make_pre_custody_member_err(
                                stage_context,
                                FilesystemPreCustodyDisposition::ValueRefusal,
                                Box::new(err),
                                None,
                            ));
                        }
                    };
                    let outcome =
                        FilesystemAtomicWriteOutcome::try_new(FilesystemAtomicWriteOutcomeParams {
                            staging_key,
                            committed_byte_length: incoming_byte_length,
                            settlement_kind:
                                FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched,
                            provisional_backup_state: ProvisionalBackupOutcome::NotApplicable,
                            settled_output_custody,
                            optional_verified_merkle_root: parts.optional_merkle_root,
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
                        target_path: parts.target_path,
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
            }
        }
    }

    let parts = fresh.into_parts();
    let optional_single_use_commit_receipt = match commit_optional_single_use_token(
        parts.optional_single_use_token,
        SingleUseCommitMode::DurableStoreCustody,
    ) {
        Ok(receipt) => receipt,
        Err(err) => {
            return Err(make_pre_custody_member_err(
                stage_context,
                FilesystemPreCustodyDisposition::ValueRefusal,
                Box::new(err),
                None,
            ));
        }
    };

    let stored_payload = match parts.optional_write_payload {
        Some(wp) => match wp.content() {
            FilesystemWriteContent::PublicOrAtRestCiphertext(bytes) => {
                StoredFilePayload::PublicOrAtRestCiphertext(bytes.clone())
            }
            FilesystemWriteContent::CustodyProtectedSecret(secret) => {
                StoredFilePayload::CustodyProtectedSecret(secret.clone())
            }
        },
        None => incoming_stored_ref,
    };

    tree.root_directory_created = true;
    tree.staging_directory_created = true;
    let tmp_name = staging_key.staging_temp_file_name().to_owned();

    match active_state {
        FilesystemSubstituteState::CrashAfterStagingBeforeRename => {
            let staged = StoredStagingArtifact {
                permission: applied_permission,
                payload: stored_payload,
                optional_merkle_root: parts.optional_merkle_root,
                integrity_digest: incoming_digest,
                corrupted_partial: false,
            };
            if let Some(mut prior) = tree.staging_temps.insert(tmp_name, staged) {
                scrub_stored_payload(&mut prior.payload);
            }
            return Err(make_post_custody_member_err(
                stage_context,
                FilesystemPostCustodyDisposition::AmbiguousInFlight,
                Box::new(
                    SubstituteFilesystemMemberError::InterruptedAfterStagingBeforeRename {
                        staging_key,
                    },
                ),
            ));
        }
        FilesystemSubstituteState::CrashAfterPartialStagingWrite => {
            let mut dropped_payload = stored_payload;
            scrub_stored_payload(&mut dropped_payload);
            let partial_payload = StoredFilePayload::PublicOrAtRestCiphertext(vec![
                0xEE_u8;
                SUBSTITUTE_PARTIAL_STAGING_TRUNCATED_BYTES
            ]);
            let staged = StoredStagingArtifact {
                permission: applied_permission,
                payload: partial_payload,
                optional_merkle_root: parts.optional_merkle_root,
                integrity_digest: incoming_digest,
                corrupted_partial: true,
            };
            if let Some(mut prior) = tree.staging_temps.insert(tmp_name, staged) {
                scrub_stored_payload(&mut prior.payload);
            }
            return Err(make_post_custody_member_err(
                stage_context,
                FilesystemPostCustodyDisposition::AmbiguousInFlight,
                Box::new(
                    SubstituteFilesystemMemberError::InterruptedDuringPartialStagingWrite {
                        staging_key,
                    },
                ),
            ));
        }
        FilesystemSubstituteState::Healthy
        | FilesystemSubstituteState::PreEffectIoUnavailable
        | FilesystemSubstituteState::PreEffectPrincipalAccessDenied
        | FilesystemSubstituteState::DeadlineElapsedBeforeEffect
        | FilesystemSubstituteState::AmbiguousCrashAfterRenameBeforeConfirmation
        | FilesystemSubstituteState::SettledPostCommitSyncFailure => {}
    }

    ensure_ancestor_directories(tree, &segments);
    let provisional_backup_state = match replacement_policy {
        AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
            ProvisionalBackupOutcome::NotApplicable
        }
        AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
            if let Some(StoredCommittedEntry::RegularFile(prior_file)) =
                tree.committed_entries.remove(&segments)
            {
                let bak_name = staging_key.provisional_backup_file_name().to_owned();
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

    if let Some(mut old_tmp) = tree.staging_temps.remove(&tmp_name) {
        scrub_stored_payload(&mut old_tmp.payload);
    }

    let committed_file = StoredRegularFile {
        permission: applied_permission,
        payload: stored_payload,
        optional_merkle_root: parts.optional_merkle_root.clone(),
        integrity_digest: incoming_digest,
        corrupted_integrity: false,
    };
    if let Some(StoredCommittedEntry::RegularFile(mut replaced)) = tree
        .committed_entries
        .insert(segments, StoredCommittedEntry::RegularFile(committed_file))
    {
        scrub_stored_payload(&mut replaced.payload);
    }

    let outcome = FilesystemAtomicWriteOutcome::try_new(FilesystemAtomicWriteOutcomeParams {
        staging_key,
        committed_byte_length: incoming_byte_length,
        settlement_kind: FilesystemAtomicWriteSettlement::StagedAndRenamed,
        provisional_backup_state,
        settled_output_custody,
        optional_verified_merkle_root: parts.optional_merkle_root,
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
        target_path: parts.target_path,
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
