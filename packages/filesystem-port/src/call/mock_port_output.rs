//! Conformant and mismatched [`FilesystemOutput`] synthesis helpers for [`super::MockFilesystemPort`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, build_single_use_commit_receipt,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParams, MerkleRoot, MerkleRootProduct, MerkleRootView,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemOperationKind, FilesystemOutputFormDescriptor,
    FilesystemStagePlanParams, StagingTempKeyDescriptor, build_filesystem_stage_plan_params,
    build_staging_temp_key_descriptor,
};
use crate::port::{
    CompensableRollbackMode, FilesystemAtomicWriteOutcomeOverrides,
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemOperationOutput,
    FilesystemOutput, FilesystemOutputOverrides, FilesystemOutputParams, FilesystemPortCallPayload,
    FilesystemReadContent, FilesystemReadEntryOverrides, FilesystemReadOutcome,
    FilesystemResumeOperationDirective, FilesystemSingleUseToken, FilesystemTargetPath,
    FilesystemTargetPathSpec, FilesystemWritePayload, ProvisionalBackupOutcome,
    build_filesystem_atomic_write_outcome, build_filesystem_output, build_filesystem_read_entry,
};

use super::pre_dispatch_and_audit::extract_merkle_root_from_view;

fn build_aligned_merkle_product(
    expected_output_form: FilesystemOutputFormDescriptor,
    target_path: &FilesystemTargetPath,
    existing_merkle: Option<&MerkleRootProduct>,
) -> Option<MerkleRootProduct> {
    let required_form = expected_output_form.verified_merkle_root_form()?;
    if let Some(product) = existing_merkle
        && product.form() == required_form
        && let Ok(decoded) = product.decode_receipt(DecodeMerkleRootParams {
            accepted_form: required_form,
        })
        && match target_path.spec() {
            FilesystemTargetPathSpec::ContentAddressedMerkle { merkle_root, .. } => {
                extract_merkle_root_from_view(decoded.view) == Some(*merkle_root)
            }
            FilesystemTargetPathSpec::RootDirectory { .. }
            | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
            | FilesystemTargetPathSpec::IdentityPartitioned { .. }
            | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => true,
        }
    {
        return Some(product.clone());
    }

    let root = target_path.optional_merkle_root().unwrap_or_else(|| {
        let scheme = required_form
            .scheme_id()
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
        let bytes = match scheme {
            CommitmentSchemeId::CtMerkle512_4kV1 => [0x61_u8; 64],
            CommitmentSchemeId::Blake3Bao1k => {
                let mut buf = [0_u8; 64];
                buf[..32].fill(0x61_u8);
                buf
            }
        };
        MerkleRoot::try_new(
            protocol_products::merkle_commitment::MerkleRootConstructorParams {
                scheme_id: scheme,
                bytes,
            },
        )
        .expect("aligned mock merkle root bytes are canonical")
    });
    let view = match required_form {
        protocol_products::merkle_commitment::MerkleRootForm::PlaintextPublic { .. } => {
            MerkleRootView::PlaintextPublic { root }
        }
        protocol_products::merkle_commitment::MerkleRootForm::PlaintextKeyed {
            scheme_id, ..
        } => MerkleRootView::PlaintextKeyed { scheme_id, root },
        protocol_products::merkle_commitment::MerkleRootForm::PlaintextAbsent { .. } => {
            MerkleRootView::PlaintextAbsent
        }
        protocol_products::merkle_commitment::MerkleRootForm::Ciphertext { scheme_id, .. } => {
            MerkleRootView::Ciphertext { scheme_id, root }
        }
        protocol_products::merkle_commitment::MerkleRootForm::Sidecar { scheme_id, .. } => {
            MerkleRootView::Sidecar { scheme_id, root }
        }
        protocol_products::merkle_commitment::MerkleRootForm::ClaimSet { .. } => {
            MerkleRootView::ClaimSet { root }
        }
    };
    Some(
        MerkleRootProduct::try_new(
            protocol_products::merkle_commitment::MerkleRootProductConstructorParams {
                form: required_form,
                view,
            },
        )
        .expect("aligned mock MerkleRootProduct satisfies form invariants"),
    )
}

pub(super) fn synthesize_conformant_output(
    expected_output_form: FilesystemOutputFormDescriptor,
    plan_params: FilesystemStagePlanParams,
    staging_key_opt: Option<StagingTempKeyDescriptor>,
    payload: FilesystemPortCallPayload,
) -> FilesystemOutput {
    let target_path = payload.envelope.target_path().clone();
    if target_path.path_form_descriptor() != expected_output_form.committed_path_form() {
        return build_filesystem_output(FilesystemOutputOverrides {
            output_form: Some(expected_output_form),
            ..Default::default()
        });
    }
    let applied_permission = expected_output_form.applied_permission_form();
    let existing_merkle = match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(f) => f.optional_merkle_root().cloned(),
        FilesystemInvocationEnvelope::ResumeByKey(r) => r.optional_merkle_root().cloned(),
    };
    let verified_merkle =
        build_aligned_merkle_product(expected_output_form, &target_path, existing_merkle.as_ref());

    let detail = match expected_output_form.operation_kind() {
        FilesystemOperationKind::EnsureScopedDirectory => {
            let staging_directory_ensured = matches!(
                target_path.spec(),
                FilesystemTargetPathSpec::RootDirectory {
                    includes_same_volume_staging_dir: true,
                    ..
                }
            );
            FilesystemOperationOutput::DirectoryEnsured {
                created_directory: true,
                staging_directory_ensured,
            }
        }
        FilesystemOperationKind::ReadCommittedEntry => {
            let read_outcome = match &payload.envelope {
                FilesystemInvocationEnvelope::Fresh(fresh) => match fresh.directive() {
                    FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: _,
                        optional_expected_secret_form: Some(secret_form),
                    } => {
                        let byte_len =
                            u64::try_from(secret_form.declared_byte_length()).unwrap_or(0_u64);
                        if byte_len > expected_output_form.max_output_bytes()
                            || applied_permission.is_directory_posture()
                        {
                            FilesystemReadOutcome::Absent
                        } else {
                            let secret = boundary_wrappers::secret_wrapper::build_secret_wrapper(
                                boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(*secret_form),
                                    secret_bytes: Some(vec![
                                        0x5C_u8;
                                        secret_form.declared_byte_length()
                                    ]),
                                },
                            );
                            FilesystemReadOutcome::Present(build_filesystem_read_entry(
                                FilesystemReadEntryOverrides {
                                    entry_kind: Some(FilesystemEntryKind::RegularFile),
                                    observed_permission: Some(applied_permission),
                                    byte_length: Some(byte_len),
                                    content: Some(FilesystemReadContent::CustodyProtectedSecret(
                                        secret,
                                    )),
                                    optional_verified_merkle_root: Some(verified_merkle),
                                },
                            ))
                        }
                    }
                    FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy:
                            FilesystemMissingEntryPolicy::ReportAbsent
                            | FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    }
                    | FilesystemFreshOperationDirective::EnsureDirectory
                    | FilesystemFreshOperationDirective::AtomicWrite
                    | FilesystemFreshOperationDirective::FinalizeProvisional { .. }
                    | FilesystemFreshOperationDirective::CompensateProvisional { .. }
                    | FilesystemFreshOperationDirective::RemoveEntry => {
                        if applied_permission.is_directory_posture() {
                            FilesystemReadOutcome::Present(build_filesystem_read_entry(
                                FilesystemReadEntryOverrides {
                                    entry_kind: Some(FilesystemEntryKind::Directory),
                                    observed_permission: Some(applied_permission),
                                    ..Default::default()
                                },
                            ))
                        } else {
                            let sample_len = 16_u64.min(expected_output_form.max_output_bytes());
                            let sample_usize = usize::try_from(sample_len).unwrap_or(0_usize);
                            FilesystemReadOutcome::Present(build_filesystem_read_entry(
                                FilesystemReadEntryOverrides {
                                    entry_kind: Some(FilesystemEntryKind::RegularFile),
                                    observed_permission: Some(applied_permission),
                                    byte_length: Some(sample_len),
                                    content: Some(FilesystemReadContent::PublicOrAtRestCiphertext(
                                        vec![0x41_u8; sample_usize],
                                    )),
                                    optional_verified_merkle_root: Some(verified_merkle),
                                },
                            ))
                        }
                    }
                },
                FilesystemInvocationEnvelope::ResumeByKey(_) => FilesystemReadOutcome::Absent,
            };
            FilesystemOperationOutput::ReadEntry(read_outcome)
        }
        FilesystemOperationKind::AtomicTempThenRenameWrite => {
            let write_form = plan_params
                .expected_input_forms()
                .atomic_write_form()
                .expect("AtomicTempThenRenameWrite carries atomic_write_form");
            let settled_output_custody = write_form.settled_output_custody();
            let (committed_bytes, settlement_kind, optional_receipt) = match payload.envelope {
                FilesystemInvocationEnvelope::Fresh(fresh) => {
                    let parts = fresh.into_parts();
                    let len = parts
                        .optional_write_payload
                        .as_ref()
                        .map_or(0_u64, FilesystemWritePayload::payload_byte_length)
                        .min(expected_output_form.max_output_bytes());
                    let receipt = if settled_output_custody.is_single_use() {
                        match parts.optional_single_use_token {
                            Some(FilesystemSingleUseToken::Wrapper(w)) => w
                                .commit(SingleUseCommitParams {
                                    mode: SingleUseCommitMode::DurableStoreCustody,
                                })
                                .ok()
                                .or_else(|| {
                                    Some(build_single_use_commit_receipt(Default::default()))
                                }),
                            Some(FilesystemSingleUseToken::DeploymentAllocation(d)) => d
                                .commit(SingleUseCommitParams {
                                    mode: SingleUseCommitMode::DurableStoreCustody,
                                })
                                .ok()
                                .map(|out| out.commit_receipt)
                                .or_else(|| {
                                    Some(build_single_use_commit_receipt(Default::default()))
                                }),
                            None => Some(build_single_use_commit_receipt(Default::default())),
                        }
                    } else {
                        None
                    };
                    (
                        len,
                        FilesystemAtomicWriteSettlement::StagedAndRenamed,
                        receipt,
                    )
                }
                FilesystemInvocationEnvelope::ResumeByKey(resume) => {
                    let len = match resume.directive() {
                        FilesystemResumeOperationDirective::AtomicWrite {
                            optional_expected_byte_length: Some(exp),
                            ..
                        } => (*exp).min(expected_output_form.max_output_bytes()),
                        FilesystemResumeOperationDirective::AtomicWrite {
                            optional_expected_byte_length: None,
                            ..
                        }
                        | FilesystemResumeOperationDirective::EnsureDirectory
                        | FilesystemResumeOperationDirective::FinalizeProvisional { .. }
                        | FilesystemResumeOperationDirective::CompensateProvisional { .. }
                        | FilesystemResumeOperationDirective::RemoveEntry => 0_u64,
                    };
                    let receipt = if settled_output_custody.is_single_use() {
                        Some(build_single_use_commit_receipt(Default::default()))
                    } else {
                        None
                    };
                    (
                        len,
                        FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched,
                        receipt,
                    )
                }
            };
            let backup_state = match write_form.replacement_policy() {
                AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
                    ProvisionalBackupOutcome::NotApplicable
                }
                AtomicTargetReplacementPolicy::ProvisionalBackupSwap => {
                    ProvisionalBackupOutcome::NoPriorTargetExisted
                }
            };
            FilesystemOperationOutput::AtomicWriteCommitted(build_filesystem_atomic_write_outcome(
                FilesystemAtomicWriteOutcomeOverrides {
                    staging_key: Some(
                        staging_key_opt.unwrap_or_else(|| {
                            build_staging_temp_key_descriptor(Default::default())
                        }),
                    ),
                    committed_byte_length: Some(committed_bytes),
                    settlement_kind: Some(settlement_kind),
                    provisional_backup_state: Some(backup_state),
                    settled_output_custody: Some(settled_output_custody),
                    optional_verified_merkle_root: Some(verified_merkle),
                    optional_single_use_commit_receipt: Some(optional_receipt),
                },
            ))
        }
        FilesystemOperationKind::FinalizeProvisionalWrite => {
            let key = match &payload.envelope {
                FilesystemInvocationEnvelope::Fresh(f) => match f.directive() {
                    FilesystemFreshOperationDirective::FinalizeProvisional {
                        provisional_staging_key,
                    } => provisional_staging_key.clone(),
                    FilesystemFreshOperationDirective::EnsureDirectory
                    | FilesystemFreshOperationDirective::ReadEntry { .. }
                    | FilesystemFreshOperationDirective::AtomicWrite
                    | FilesystemFreshOperationDirective::CompensateProvisional { .. }
                    | FilesystemFreshOperationDirective::RemoveEntry => {
                        build_staging_temp_key_descriptor(Default::default())
                    }
                },
                FilesystemInvocationEnvelope::ResumeByKey(r) => match r.directive() {
                    FilesystemResumeOperationDirective::FinalizeProvisional {
                        provisional_staging_key,
                    } => provisional_staging_key.clone(),
                    FilesystemResumeOperationDirective::EnsureDirectory
                    | FilesystemResumeOperationDirective::AtomicWrite { .. }
                    | FilesystemResumeOperationDirective::CompensateProvisional { .. }
                    | FilesystemResumeOperationDirective::RemoveEntry => {
                        build_staging_temp_key_descriptor(Default::default())
                    }
                },
            };
            FilesystemOperationOutput::ProvisionalWriteFinalized {
                provisional_staging_key: key,
                retired_backup_file: false,
            }
        }
        FilesystemOperationKind::CompensateProvisionalWrite => {
            let (key, rollback_mode) = match &payload.envelope {
                FilesystemInvocationEnvelope::Fresh(f) => match f.directive() {
                    FilesystemFreshOperationDirective::CompensateProvisional {
                        provisional_staging_key,
                        rollback_mode,
                    } => (provisional_staging_key.clone(), *rollback_mode),
                    FilesystemFreshOperationDirective::EnsureDirectory
                    | FilesystemFreshOperationDirective::ReadEntry { .. }
                    | FilesystemFreshOperationDirective::AtomicWrite
                    | FilesystemFreshOperationDirective::FinalizeProvisional { .. }
                    | FilesystemFreshOperationDirective::RemoveEntry => (
                        build_staging_temp_key_descriptor(Default::default()),
                        CompensableRollbackMode::RemoveNewlyCreatedTarget,
                    ),
                },
                FilesystemInvocationEnvelope::ResumeByKey(r) => match r.directive() {
                    FilesystemResumeOperationDirective::CompensateProvisional {
                        provisional_staging_key,
                        rollback_mode,
                    } => (provisional_staging_key.clone(), *rollback_mode),
                    FilesystemResumeOperationDirective::EnsureDirectory
                    | FilesystemResumeOperationDirective::AtomicWrite { .. }
                    | FilesystemResumeOperationDirective::FinalizeProvisional { .. }
                    | FilesystemResumeOperationDirective::RemoveEntry => (
                        build_staging_temp_key_descriptor(Default::default()),
                        CompensableRollbackMode::RemoveNewlyCreatedTarget,
                    ),
                },
            };
            FilesystemOperationOutput::ProvisionalWriteCompensated {
                provisional_staging_key: key,
                rollback_mode,
                restored_or_removed: false,
            }
        }
        FilesystemOperationKind::RemoveScopedEntry => {
            FilesystemOperationOutput::ScopedEntryRemoved {
                existed_prior_to_removal: false,
            }
        }
    };

    FilesystemOutput::try_new(FilesystemOutputParams {
        output_form: expected_output_form,
        target_path,
        applied_permission,
        detail,
    })
    .expect("MockFilesystemPort conformant output satisfies FilesystemOutput invariants")
}

pub(super) fn synthesize_mismatched_output(
    expected_output_form: FilesystemOutputFormDescriptor,
) -> FilesystemOutput {
    let alternate_operation = if expected_output_form.operation_kind()
        == FilesystemOperationKind::EnsureScopedDirectory
    {
        FilesystemOperationKind::RemoveScopedEntry
    } else {
        FilesystemOperationKind::EnsureScopedDirectory
    };
    let alternate_plan = build_filesystem_stage_plan_params(
        crate::declaration::FilesystemStagePlanParamsOverrides {
            operation_kind: Some(alternate_operation),
            ..Default::default()
        },
    );
    let mismatched_form = FilesystemOutputFormDescriptor::from_admitted_stage(&alternate_plan);
    build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(mismatched_form),
        ..Default::default()
    })
}
