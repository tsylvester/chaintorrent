//! Deterministic seeded multi-sample `proptest` strategy (`arb_filesystem_output_for_plan`) for [`super::FilesystemOutput`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    build_single_use_commit_receipt,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemOperationKind, FilesystemOutputFormDescriptor,
    FilesystemStagePlanParams,
};

use super::interface::{
    CompensableRollbackMode, FilesystemAtomicWriteOutcome, FilesystemAtomicWriteOutcomeParams,
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemOperationOutput,
    FilesystemOutput, FilesystemOutputParams, FilesystemReadContent, FilesystemReadEntry,
    FilesystemReadEntryParams, FilesystemReadOutcome, ProvisionalBackupOutcome,
};
use super::mock_proptest::{
    arb_from_slice, arb_staging_key_for_scope, arb_target_path_for_descriptor,
};
use super::mock_proptest_plan::arb_optional_merkle_product_for_form;

/// Deterministic seeded multi-sample `proptest` strategy emitting valid [`FilesystemOutput`] values aligned with `plan_params`.
pub fn arb_filesystem_output_for_plan(
    plan_params: FilesystemStagePlanParams,
) -> BoxedStrategy<FilesystemOutput> {
    let output_form = FilesystemOutputFormDescriptor::from_admitted_stage(&plan_params);
    let applied_permission = output_form.applied_permission_form();
    let max_output_bytes = output_form.max_output_bytes();
    let verified_root_form = output_form.verified_merkle_root_form();

    let detail_strategy: BoxedStrategy<FilesystemOperationOutput> = match output_form
        .operation_kind()
    {
        FilesystemOperationKind::EnsureScopedDirectory => (any::<bool>(), any::<bool>())
            .prop_map(|(created_directory, staging_directory_ensured)| {
                FilesystemOperationOutput::DirectoryEnsured {
                    created_directory,
                    staging_directory_ensured,
                }
            })
            .boxed(),
        FilesystemOperationKind::ReadCommittedEntry => {
            let absent_arm = Just(FilesystemOperationOutput::ReadEntry(
                FilesystemReadOutcome::Absent,
            ))
            .boxed();
            if applied_permission.is_directory_posture() {
                let dir_entry = FilesystemReadEntry::try_new(FilesystemReadEntryParams {
                    entry_kind: FilesystemEntryKind::Directory,
                    observed_permission: applied_permission,
                    byte_length: 0_u64,
                    content: FilesystemReadContent::DirectoryMetadataOnly,
                    optional_verified_merkle_root: None,
                })
                .expect("Directory read entry is valid");
                prop_oneof![
                    absent_arm,
                    Just(FilesystemOperationOutput::ReadEntry(
                        FilesystemReadOutcome::Present(dir_entry),
                    )),
                ]
                .boxed()
            } else {
                let max_sample =
                    usize::try_from(max_output_bytes.min(512_u64)).unwrap_or(512_usize);
                let public_present = (
                    (0_usize..=max_sample).prop_flat_map(|len| collection::vec(any::<u8>(), len)),
                    arb_optional_merkle_product_for_form(verified_root_form),
                )
                    .prop_map(move |(bytes, optional_verified_merkle_root)| {
                        let byte_length = u64::try_from(bytes.len()).unwrap_or(0_u64);
                        let entry = FilesystemReadEntry::try_new(FilesystemReadEntryParams {
                            entry_kind: FilesystemEntryKind::RegularFile,
                            observed_permission: applied_permission,
                            byte_length,
                            content: FilesystemReadContent::PublicOrAtRestCiphertext(bytes),
                            optional_verified_merkle_root,
                        })
                        .expect("RegularFile public read entry is valid");
                        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry))
                    })
                    .boxed();
                let secret_max = max_sample.clamp(1_usize, 64_usize);
                let secret_present = (
                    1_usize..=secret_max,
                    1_u8..=255_u8,
                    arb_optional_merkle_product_for_form(verified_root_form),
                )
                    .prop_map(move |(secret_len, fill, optional_verified_merkle_root)| {
                        let secret_form = SecretFormDescriptor::WrappingKey {
                            declared_byte_length: secret_len,
                        };
                        let secret =
                            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![fill; secret_len]),
                            });
                        let byte_length = u64::try_from(secret_len).unwrap_or(1_u64);
                        let entry = FilesystemReadEntry::try_new(FilesystemReadEntryParams {
                            entry_kind: FilesystemEntryKind::RegularFile,
                            observed_permission: applied_permission,
                            byte_length,
                            content: FilesystemReadContent::CustodyProtectedSecret(secret),
                            optional_verified_merkle_root,
                        })
                        .expect("RegularFile custody-secret read entry is valid");
                        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry))
                    })
                    .boxed();
                prop_oneof![absent_arm, public_present, secret_present].boxed()
            }
        }
        FilesystemOperationKind::AtomicTempThenRenameWrite => {
            let write_form = plan_params
                .expected_input_forms()
                .atomic_write_form()
                .expect("AtomicTempThenRenameWrite carries atomic_write_form");
            let settled_output_custody = write_form.settled_output_custody();
            let single_use_receipt: Option<SingleUseCommitReceipt> =
                if settled_output_custody.is_single_use() {
                    let receipt_opts = write_form
                        .optional_single_use_input()
                        .map(|su_form| SingleUseCommitReceiptOverrides {
                            form_descriptor: Some(su_form),
                            commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                        })
                        .unwrap_or_default();
                    Some(build_single_use_commit_receipt(receipt_opts))
                } else {
                    None
                };
            let backup_strategy = match write_form.replacement_policy() {
                AtomicTargetReplacementPolicy::CreateOrIdempotentMatch => {
                    Just(ProvisionalBackupOutcome::NotApplicable).boxed()
                }
                AtomicTargetReplacementPolicy::ProvisionalBackupSwap => prop_oneof![
                    Just(ProvisionalBackupOutcome::BackedUpPriorTarget),
                    Just(ProvisionalBackupOutcome::NoPriorTargetExisted),
                ]
                .boxed(),
            };
            (
                arb_staging_key_for_scope(IdempotencyScopeKind::StageExecution),
                0_u64..=max_output_bytes.min(4_096_u64),
                arb_from_slice(&FilesystemAtomicWriteSettlement::ALL),
                backup_strategy,
                arb_optional_merkle_product_for_form(verified_root_form),
            )
                .prop_map(
                    move |(
                        staging_key,
                        committed_byte_length,
                        settlement_kind,
                        provisional_backup_state,
                        optional_verified_merkle_root,
                    )| {
                        let outcome = FilesystemAtomicWriteOutcome::try_new(
                            FilesystemAtomicWriteOutcomeParams {
                                staging_key,
                                committed_byte_length,
                                settlement_kind,
                                provisional_backup_state,
                                settled_output_custody,
                                optional_verified_merkle_root,
                                optional_single_use_commit_receipt: single_use_receipt,
                            },
                        )
                        .expect("plan-aligned FilesystemAtomicWriteOutcome is valid");
                        FilesystemOperationOutput::AtomicWriteCommitted(outcome)
                    },
                )
                .boxed()
        }
        FilesystemOperationKind::FinalizeProvisionalWrite => (
            arb_staging_key_for_scope(IdempotencyScopeKind::SagaFinalizer),
            any::<bool>(),
        )
            .prop_map(|(provisional_staging_key, retired_backup_file)| {
                FilesystemOperationOutput::ProvisionalWriteFinalized {
                    provisional_staging_key,
                    retired_backup_file,
                }
            })
            .boxed(),
        FilesystemOperationKind::CompensateProvisionalWrite => (
            arb_staging_key_for_scope(IdempotencyScopeKind::SagaCompensation),
            arb_from_slice(&CompensableRollbackMode::ALL),
            any::<bool>(),
        )
            .prop_map(
                |(provisional_staging_key, rollback_mode, restored_or_removed)| {
                    FilesystemOperationOutput::ProvisionalWriteCompensated {
                        provisional_staging_key,
                        rollback_mode,
                        restored_or_removed,
                    }
                },
            )
            .boxed(),
        FilesystemOperationKind::RemoveScopedEntry => any::<bool>()
            .prop_map(
                |existed_prior_to_removal| FilesystemOperationOutput::ScopedEntryRemoved {
                    existed_prior_to_removal,
                },
            )
            .boxed(),
    };

    (
        arb_target_path_for_descriptor(output_form.committed_path_form()),
        detail_strategy,
    )
        .prop_map(move |(target_path, detail)| {
            FilesystemOutput::try_new(FilesystemOutputParams {
                output_form,
                target_path,
                applied_permission,
                detail,
            })
            .expect("plan-aligned FilesystemOutputParams satisfy try_new")
        })
        .boxed()
}
