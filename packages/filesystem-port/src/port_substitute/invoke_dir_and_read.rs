//! `EnsureScopedDirectory` and `ReadCommittedEntry` handlers plus shared single-use commit helper for [`super::FilesystemPortSubstitute`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use crate::declaration::{
    FilesystemOutputFormDescriptor, FilesystemStagePlanParams, PrincipalPermissionFormDescriptor,
};
use crate::error::{FilesystemPreCustodyDisposition, FilesystemStageErrorContext};
use crate::port::{
    FilesystemEntryKind, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemMissingEntryPolicy, FilesystemOperationOutput, FilesystemOutput,
    FilesystemOutputParams, FilesystemPortCallPayload, FilesystemReadContent, FilesystemReadEntry,
    FilesystemReadEntryParams, FilesystemReadOutcome, FilesystemSingleUseToken,
    FilesystemTargetPathSpec,
};

use super::interface::SubstituteFilesystemMemberError;
use super::interface_substitute::{
    InternalInvokeReturn, InternalOptionalCommitReceiptReturn, ScopeVirtualTree,
    StoredCommittedEntry, StoredFilePayload,
};
use super::invoke_validation::make_pre_custody_member_err;
use super::virtual_tree::{
    canonical_committed_segments, compute_content_integrity_digest, emit_setting_event,
    ensure_ancestor_directories, stored_payload_byte_len, wrap_bytes_as_secret,
};

pub(super) fn commit_optional_single_use_token(
    token: Option<FilesystemSingleUseToken>,
    mode: SingleUseCommitMode,
) -> InternalOptionalCommitReceiptReturn {
    match token {
        None => Ok(None),
        Some(FilesystemSingleUseToken::Wrapper(wrapper)) => wrapper
            .commit(SingleUseCommitParams { mode })
            .map(Some)
            .map_err(|_| SubstituteFilesystemMemberError::SingleUseTokenCommitFailed),
        Some(FilesystemSingleUseToken::DeploymentAllocation(dep)) => dep
            .commit(SingleUseCommitParams { mode })
            .map(|outcome| Some(outcome.commit_receipt))
            .map_err(|_| SubstituteFilesystemMemberError::SingleUseTokenCommitFailed),
    }
}

pub(super) fn execute_ensure_scoped_directory(
    tree: &mut ScopeVirtualTree,
    expected_output_form: FilesystemOutputFormDescriptor,
    stage_context: FilesystemStageErrorContext,
    payload: FilesystemPortCallPayload,
) -> InternalInvokeReturn {
    let target_path = payload.envelope.target_path().clone();
    let Some(segments) = canonical_committed_segments(&target_path) else {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                expected: FilesystemEntryKind::Directory,
                actual: FilesystemEntryKind::RegularFile,
            }),
            payload.into_recovered_inputs(),
        ));
    };

    if !segments.is_empty()
        && let Some(existing) = tree.committed_entries.get(&segments)
    {
        match existing {
            StoredCommittedEntry::RegularFile(_) => {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::EntryKindConflict {
                        expected: FilesystemEntryKind::Directory,
                        actual: FilesystemEntryKind::RegularFile,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
            StoredCommittedEntry::Directory { permission } => {
                if *permission != PrincipalPermissionFormDescriptor::DirectoryExclusive {
                    return Err(make_pre_custody_member_err(
                        stage_context,
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        Box::new(SubstituteFilesystemMemberError::PermissionPostureMismatch {
                            expected: PrincipalPermissionFormDescriptor::DirectoryExclusive,
                            actual: *permission,
                        }),
                        payload.into_recovered_inputs(),
                    ));
                }
            }
        }
    }

    let (created_directory, staging_directory_ensured) = if segments.is_empty() {
        let created = !tree.root_directory_created;
        tree.root_directory_created = true;
        let includes_staging = matches!(
            target_path.spec(),
            FilesystemTargetPathSpec::RootDirectory {
                includes_same_volume_staging_dir: true,
                ..
            }
        );
        if includes_staging {
            tree.staging_directory_created = true;
        }
        (created, includes_staging)
    } else {
        ensure_ancestor_directories(tree, &segments);
        let existed = tree.committed_entries.contains_key(&segments);
        if !existed {
            tree.committed_entries.insert(
                segments,
                StoredCommittedEntry::Directory {
                    permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
                },
            );
        }
        (!existed, false)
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
        applied_permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
        detail: FilesystemOperationOutput::DirectoryEnsured {
            created_directory,
            staging_directory_ensured,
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

pub(super) fn execute_read_committed_entry(
    tree: &ScopeVirtualTree,
    integrity_key: &SecretWrapper,
    plan_params: &FilesystemStagePlanParams,
    expected_output_form: FilesystemOutputFormDescriptor,
    stage_context: FilesystemStageErrorContext,
    payload: FilesystemPortCallPayload,
) -> InternalInvokeReturn {
    let holder_scope = plan_params.holder_scope();
    let (missing_entry_policy, optional_expected_secret_form, principal_permission, target_path) =
        match &payload.envelope {
            FilesystemInvocationEnvelope::Fresh(fresh) => match fresh.directive() {
                FilesystemFreshOperationDirective::ReadEntry {
                    missing_entry_policy,
                    optional_expected_secret_form,
                } => (
                    *missing_entry_policy,
                    *optional_expected_secret_form,
                    fresh.principal_permission(),
                    fresh.target_path().clone(),
                ),
                FilesystemFreshOperationDirective::EnsureDirectory
                | FilesystemFreshOperationDirective::AtomicWrite
                | FilesystemFreshOperationDirective::FinalizeProvisional { .. }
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
            FilesystemInvocationEnvelope::ResumeByKey(_) => {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(
                        SubstituteFilesystemMemberError::ReadOnlyStageDisallowsKeyResume {
                            operation_kind: plan_params.operation_kind(),
                        },
                    ),
                    payload.into_recovered_inputs(),
                ));
            }
        };

    let Some(segments) = canonical_committed_segments(&target_path) else {
        return Err(make_pre_custody_member_err(
            stage_context,
            FilesystemPreCustodyDisposition::ValueRefusal,
            Box::new(SubstituteFilesystemMemberError::MissingCommittedEntry { holder_scope }),
            payload.into_recovered_inputs(),
        ));
    };

    let maybe_entry: Option<StoredCommittedEntry> = if segments.is_empty() {
        if tree.root_directory_created {
            Some(StoredCommittedEntry::Directory {
                permission: PrincipalPermissionFormDescriptor::DirectoryExclusive,
            })
        } else {
            None
        }
    } else {
        tree.committed_entries.get(&segments).cloned()
    };

    let read_outcome = match maybe_entry {
        None => match missing_entry_policy {
            FilesystemMissingEntryPolicy::ReportAbsent => FilesystemReadOutcome::Absent,
            FilesystemMissingEntryPolicy::RefuseWhenMissing => {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::MissingCommittedEntry {
                        holder_scope,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
        },
        Some(StoredCommittedEntry::Directory { permission }) => {
            if principal_permission != PrincipalPermissionFormDescriptor::DirectoryExclusive
                || permission != PrincipalPermissionFormDescriptor::DirectoryExclusive
            {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::PermissionPostureMismatch {
                        expected: principal_permission,
                        actual: permission,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
            if optional_expected_secret_form.is_some()
                || expected_output_form.verified_merkle_root_form().is_some()
            {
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
            let entry = FilesystemReadEntry::try_new(FilesystemReadEntryParams {
                entry_kind: FilesystemEntryKind::Directory,
                observed_permission: permission,
                byte_length: 0,
                content: FilesystemReadContent::DirectoryMetadataOnly,
                optional_verified_merkle_root: None,
            })
            .map_err(|err| {
                make_pre_custody_member_err(
                    stage_context.clone(),
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(err),
                    None,
                )
            })?;
            FilesystemReadOutcome::Present(entry)
        }
        Some(StoredCommittedEntry::RegularFile(file)) => {
            if file.permission != principal_permission {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(SubstituteFilesystemMemberError::PermissionPostureMismatch {
                        expected: principal_permission,
                        actual: file.permission,
                    }),
                    payload.into_recovered_inputs(),
                ));
            }
            let byte_length = stored_payload_byte_len(&file.payload);
            let max_io = plan_params.max_io_bytes();
            if byte_length > max_io {
                emit_setting_event("plan_params.max_io_bytes", byte_length, max_io);
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(
                        SubstituteFilesystemMemberError::WritePayloadExceedsStageCeiling {
                            actual_bytes: byte_length,
                            declared_write_max_bytes: max_io,
                            stage_max_io_bytes: max_io,
                        },
                    ),
                    payload.into_recovered_inputs(),
                ));
            }
            let recomputed = compute_content_integrity_digest(integrity_key, &file.payload);
            if file.corrupted_integrity || recomputed != file.integrity_digest {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(
                        SubstituteFilesystemMemberError::CorruptedCommittedEntryIntegrity {
                            holder_scope,
                        },
                    ),
                    payload.into_recovered_inputs(),
                ));
            }
            let expected_merkle_form = expected_output_form.verified_merkle_root_form();
            if expected_merkle_form.is_some()
                && file.optional_merkle_root.as_ref().map(|m| m.form()) != expected_merkle_form
            {
                return Err(make_pre_custody_member_err(
                    stage_context,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(
                        SubstituteFilesystemMemberError::ContentAddressedMerkleRootDisagreement,
                    ),
                    payload.into_recovered_inputs(),
                ));
            }

            let read_content = match (&file.payload, optional_expected_secret_form) {
                (StoredFilePayload::CustodyProtectedSecret(_), None) => {
                    return Err(make_pre_custody_member_err(
                        stage_context,
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        Box::new(
                            SubstituteFilesystemMemberError::CustodySecretRequiresExpectedSecretForm,
                        ),
                        payload.into_recovered_inputs(),
                    ));
                }
                (StoredFilePayload::CustodyProtectedSecret(secret), Some(expected_form)) => {
                    if secret.form_descriptor() != expected_form {
                        return Err(make_pre_custody_member_err(
                            stage_context,
                            FilesystemPreCustodyDisposition::ValueRefusal,
                            Box::new(
                                SubstituteFilesystemMemberError::SecretFormDisagreementOnRead {
                                    expected_form,
                                    actual_form: secret.form_descriptor(),
                                },
                            ),
                            payload.into_recovered_inputs(),
                        ));
                    }
                    FilesystemReadContent::CustodyProtectedSecret(secret.clone())
                }
                (StoredFilePayload::PublicOrAtRestCiphertext(bytes), None) => {
                    FilesystemReadContent::PublicOrAtRestCiphertext(bytes.clone())
                }
                (StoredFilePayload::PublicOrAtRestCiphertext(bytes), Some(expected_form)) => {
                    match wrap_bytes_as_secret(expected_form, bytes.clone()) {
                        Ok(secret) => FilesystemReadContent::CustodyProtectedSecret(secret),
                        Err(err) => {
                            return Err(make_pre_custody_member_err(
                                stage_context,
                                FilesystemPreCustodyDisposition::ValueRefusal,
                                Box::new(err),
                                payload.into_recovered_inputs(),
                            ));
                        }
                    }
                }
            };

            let optional_verified_merkle_root = if expected_merkle_form.is_some() {
                file.optional_merkle_root
            } else {
                None
            };

            let entry = FilesystemReadEntry::try_new(FilesystemReadEntryParams {
                entry_kind: FilesystemEntryKind::RegularFile,
                observed_permission: file.permission,
                byte_length,
                content: read_content,
                optional_verified_merkle_root,
            })
            .map_err(|err| {
                make_pre_custody_member_err(
                    stage_context.clone(),
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    Box::new(err),
                    None,
                )
            })?;
            FilesystemReadOutcome::Present(entry)
        }
    };

    if let FilesystemInvocationEnvelope::Fresh(fresh) = payload.envelope {
        let parts = fresh.into_parts();
        if let Err(err) = commit_optional_single_use_token(
            parts.optional_single_use_token,
            SingleUseCommitMode::OutputEmission,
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
        applied_permission: principal_permission,
        detail: FilesystemOperationOutput::ReadEntry(read_outcome),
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
