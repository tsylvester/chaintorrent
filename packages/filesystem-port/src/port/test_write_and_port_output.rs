//! Unit tests for [`super::FilesystemAtomicWriteOutcome`], [`super::FilesystemOutput`], and [`super::IFilesystemPort`] dynamic dispatch.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::single_use_wrapper::build_single_use_commit_receipt;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    build_merkle_root, build_merkle_root_product,
};

use crate::declaration::{
    FilesystemHolderScope, FilesystemOperationKind, FilesystemOutputFormDescriptorOverrides,
    FilesystemPathFormDescriptor, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    PrincipalPermissionFormDescriptor, build_filesystem_output_form_descriptor,
    build_staging_temp_key_descriptor,
};

use super::{
    BoxedFilesystemPort, CompensableRollbackMode, FilesystemAtomicWriteOutcome,
    FilesystemAtomicWriteOutcomeOverrides, FilesystemAtomicWriteOutcomeParamsOverrides,
    FilesystemAtomicWriteSettlement, FilesystemOperationOutput, FilesystemOutput,
    FilesystemOutputOverrides, FilesystemOutputParamsOverrides, FilesystemPortCallFuture,
    FilesystemPortCallParams, FilesystemPortCallPayload, FilesystemPortError,
    FilesystemReadContent, FilesystemReadEntryOverrides, FilesystemReadOutcome,
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, IFilesystemPort,
    ProvisionalBackupOutcome, build_filesystem_atomic_write_outcome,
    build_filesystem_atomic_write_outcome_params, build_filesystem_output,
    build_filesystem_output_params, build_filesystem_port_call_params,
    build_filesystem_port_call_payload, build_filesystem_read_entry, build_filesystem_target_path,
};

/// Covers: PR-04@v2, BRANCH-ATOMIC-WRITE-OUTCOME-CUSTODY-OR-LENGTH-VIOLATION, BRANCH-ATOMIC-WRITE-OUTCOME-VALID
/// Contract: FilesystemAtomicWriteOutcome::try_new refuses committed_byte_length above MAX_ATOMIC_WRITE_PAYLOAD_BYTES and single-use custody mode mismatches with optional_single_use_commit_receipt, while admitting aligned multi-use and claim-once write outcomes.
/// Arrange: an outcome exceeding MAX_ATOMIC_WRITE_PAYLOAD_BYTES, a PublicSingleUseClaimOnce outcome without receipt, a PublicMultiUse outcome carrying a receipt, and a valid PublicSingleUseClaimOnce outcome carrying a receipt.
/// Act: evaluate FilesystemAtomicWriteOutcome::try_new across all four parameter sets.
/// Assert: oversized byte count returns CommittedBytesExceedMaximum, mismatched custody modes return SingleUseCustodyReceiptMismatch, and aligned single-use outcome succeeds with exact accessors.
#[test]
fn atomic_write_outcome_enforces_byte_bounds_and_single_use_receipt_agreement() {
    // Arrange
    let staging_key = build_staging_temp_key_descriptor(Default::default());
    let receipt = build_single_use_commit_receipt(Default::default());

    // Act
    let over_bytes = FilesystemAtomicWriteOutcome::try_new(
        build_filesystem_atomic_write_outcome_params(FilesystemAtomicWriteOutcomeParamsOverrides {
            committed_byte_length: Some(MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1)),
            ..Default::default()
        }),
    );
    let missing_receipt = FilesystemAtomicWriteOutcome::try_new(
        build_filesystem_atomic_write_outcome_params(FilesystemAtomicWriteOutcomeParamsOverrides {
            settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
            optional_single_use_commit_receipt: Some(None),
            ..Default::default()
        }),
    );
    let unexpected_receipt = FilesystemAtomicWriteOutcome::try_new(
        build_filesystem_atomic_write_outcome_params(FilesystemAtomicWriteOutcomeParamsOverrides {
            optional_single_use_commit_receipt: Some(Some(receipt)),
            ..Default::default()
        }),
    );
    let valid_claim_once = FilesystemAtomicWriteOutcome::try_new(
        build_filesystem_atomic_write_outcome_params(FilesystemAtomicWriteOutcomeParamsOverrides {
            staging_key: Some(staging_key.clone()),
            committed_byte_length: Some(64),
            settlement_kind: Some(FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume),
            provisional_backup_state: Some(ProvisionalBackupOutcome::BackedUpPriorTarget),
            settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
            optional_single_use_commit_receipt: Some(Some(receipt)),
            ..Default::default()
        }),
    )
    .expect("aligned single-use atomic write outcome is valid");

    // Assert
    assert_eq!(
        over_bytes,
        Err(FilesystemPortError::CommittedBytesExceedMaximum {
            actual_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1),
            max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        })
    );
    assert_eq!(
        missing_receipt,
        Err(FilesystemPortError::SingleUseCustodyReceiptMismatch {
            settled_output_custody: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            has_commit_receipt: false,
        })
    );
    assert_eq!(
        unexpected_receipt,
        Err(FilesystemPortError::SingleUseCustodyReceiptMismatch {
            settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
            has_commit_receipt: true,
        })
    );
    assert_eq!(valid_claim_once.staging_key(), &staging_key);
    assert_eq!(valid_claim_once.committed_byte_length(), 64);
    assert_eq!(
        valid_claim_once.settlement_kind(),
        FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume
    );
    assert_eq!(
        valid_claim_once.provisional_backup_state(),
        ProvisionalBackupOutcome::BackedUpPriorTarget
    );
    assert_eq!(
        valid_claim_once.settled_output_custody(),
        OutputSlotCustodyMode::PublicSingleUseClaimOnce
    );
    assert_eq!(
        valid_claim_once.optional_single_use_commit_receipt(),
        Some(receipt)
    );
} // atomic_write_outcome_enforces_byte_bounds_and_single_use_receipt_agreement

/// Covers: SI-05@v2, PR-04@v2, BRANCH-FILESYSTEM-OUTPUT-FORM-AGREEMENT-VIOLATION, BRANCH-FILESYSTEM-OUTPUT-VALID
/// Contract: FilesystemOutput::try_new rejects operation, path-form, permission-form, byte-ceiling, and MerkleRootForm disagreements with FilesystemOutputFormDescriptor, while admitting compliant outputs and dispatching cleanly through BoxedFilesystemPort.
/// Arrange: default ConfigurationStore write output_form, PlaintextCasStore write output_form, five mismatched FilesystemOutputParams cases, and a BoxedFilesystemPort returning a valid FilesystemOutput.
/// Act: evaluate FilesystemOutput::try_new on all five mismatches and invoke BoxedFilesystemPort.
/// Assert: each mismatch returns its exact FilesystemPortError variant, all six FilesystemOperationOutput operation_kind projections match, and BoxedFilesystemPort resolves to the valid FilesystemOutput.
#[test]
fn filesystem_output_enforces_form_agreement_and_dispatches_via_boxed_port() {
    struct EchoOutputPort {
        canned: FilesystemOutput,
    }
    impl IFilesystemPort for EchoOutputPort {
        fn invoke<'a>(
            &'a self,
            _params: FilesystemPortCallParams,
            _payload: FilesystemPortCallPayload,
        ) -> FilesystemPortCallFuture<'a> {
            let output = self.canned.clone();
            Box::pin(async move { Ok(output) })
        }
    }

    // Arrange
    let small_plan = crate::declaration::build_filesystem_stage_plan_params(
        crate::declaration::FilesystemStagePlanParamsOverrides {
            expected_input_forms: Some(crate::declaration::build_filesystem_input_slot_forms(
                crate::declaration::FilesystemInputSlotFormsOverrides {
                    atomic_write_form: Some(Some(
                        crate::declaration::build_atomic_write_form_descriptor(
                            crate::declaration::AtomicWriteFormDescriptorOverrides {
                                max_payload_bytes: Some(16_u64),
                                ..Default::default()
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )),
            max_io_bytes: Some(16_u64),
            ..Default::default()
        },
    );
    let write_output_form =
        build_filesystem_output_form_descriptor(FilesystemOutputFormDescriptorOverrides {
            plan_params: Some(small_plan),
        });
    let read_small_plan = crate::declaration::build_filesystem_stage_plan_params(
        crate::declaration::FilesystemStagePlanParamsOverrides {
            operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
            expected_input_forms: Some(crate::declaration::build_filesystem_input_slot_forms(
                crate::declaration::FilesystemInputSlotFormsOverrides {
                    atomic_write_form: Some(None),
                    ..Default::default()
                },
            )),
            effect_declaration: Some(crate::declaration::FilesystemEffectDeclaration::ReadOnly {
                can_refuse_after_admission: true,
            }),
            max_io_bytes: Some(16_u64),
            ..Default::default()
        },
    );
    let read_output_form =
        build_filesystem_output_form_descriptor(FilesystemOutputFormDescriptorOverrides {
            plan_params: Some(read_small_plan),
        });
    let wrong_target = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: false,
        }),
    });
    let unexpected_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: Some(MerkleRootView::PlaintextPublic {
            root: build_merkle_root(Default::default()),
        }),
    });

    // Act
    let op_mismatch = FilesystemOutput::try_new(build_filesystem_output_params(
        FilesystemOutputParamsOverrides {
            output_form: Some(write_output_form),
            detail: Some(FilesystemOperationOutput::ScopedEntryRemoved {
                existed_prior_to_removal: true,
            }),
            ..Default::default()
        },
    ));
    let path_mismatch = FilesystemOutput::try_new(build_filesystem_output_params(
        FilesystemOutputParamsOverrides {
            output_form: Some(write_output_form),
            target_path: Some(wrong_target),
            ..Default::default()
        },
    ));
    let perm_mismatch = FilesystemOutput::try_new(build_filesystem_output_params(
        FilesystemOutputParamsOverrides {
            output_form: Some(write_output_form),
            applied_permission: Some(PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile),
            ..Default::default()
        },
    ));
    let bytes_exceed = FilesystemOutput::try_new(build_filesystem_output_params(
        FilesystemOutputParamsOverrides {
            output_form: Some(write_output_form),
            detail: Some(FilesystemOperationOutput::AtomicWriteCommitted(
                build_filesystem_atomic_write_outcome(FilesystemAtomicWriteOutcomeOverrides {
                    committed_byte_length: Some(32_u64),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    ));
    let merkle_mismatch = FilesystemOutput::try_new(build_filesystem_output_params(
        FilesystemOutputParamsOverrides {
            output_form: Some(write_output_form),
            detail: Some(FilesystemOperationOutput::AtomicWriteCommitted(
                build_filesystem_atomic_write_outcome(FilesystemAtomicWriteOutcomeOverrides {
                    committed_byte_length: Some(8_u64),
                    optional_verified_merkle_root: Some(Some(unexpected_root.clone())),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    ));
    let read_bytes_exceed = FilesystemOutput::try_new(build_filesystem_output_params(
        FilesystemOutputParamsOverrides {
            output_form: Some(read_output_form),
            detail: Some(FilesystemOperationOutput::ReadEntry(
                FilesystemReadOutcome::Present(build_filesystem_read_entry(
                    FilesystemReadEntryOverrides {
                        byte_length: Some(20_u64),
                        content: Some(FilesystemReadContent::PublicOrAtRestCiphertext(vec![
                            0x55_u8;
                            20
                        ])),
                        ..Default::default()
                    },
                )),
            )),
            ..Default::default()
        },
    ));
    let read_merkle_mismatch = FilesystemOutput::try_new(build_filesystem_output_params(
        FilesystemOutputParamsOverrides {
            output_form: Some(read_output_form),
            detail: Some(FilesystemOperationOutput::ReadEntry(
                FilesystemReadOutcome::Present(build_filesystem_read_entry(
                    FilesystemReadEntryOverrides {
                        byte_length: Some(8_u64),
                        content: Some(FilesystemReadContent::PublicOrAtRestCiphertext(vec![
                            0x44_u8;
                            8
                        ])),
                        optional_verified_merkle_root: Some(Some(unexpected_root.clone())),
                        ..Default::default()
                    },
                )),
            )),
            ..Default::default()
        },
    ));

    let valid_output = build_filesystem_output(FilesystemOutputOverrides {
        output_form: Some(write_output_form),
        ..Default::default()
    });
    let boxed_port: BoxedFilesystemPort = Box::new(EchoOutputPort {
        canned: valid_output.clone(),
    });
    let mut fut = boxed_port.invoke(
        build_filesystem_port_call_params(Default::default()),
        build_filesystem_port_call_payload(Default::default()),
    );
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let polled = fut.as_mut().poll(&mut cx);

    // Assert
    assert_eq!(
        op_mismatch,
        Err(FilesystemPortError::OutputOperationMismatch {
            expected_operation: FilesystemOperationKind::AtomicTempThenRenameWrite,
            actual_operation: FilesystemOperationKind::RemoveScopedEntry,
        })
    );
    assert_eq!(
        path_mismatch,
        Err(FilesystemPortError::OutputPathFormMismatch {
            expected_path_form: FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                max_relative_depth: 4_u8,
            },
            actual_path_form: FilesystemPathFormDescriptor::RootDirectory {
                holder_scope: FilesystemHolderScope::ConfigurationStore,
                includes_same_volume_staging_dir: false,
            },
        })
    );
    assert_eq!(
        perm_mismatch,
        Err(FilesystemPortError::OutputPermissionFormMismatch {
            expected_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
            actual_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        })
    );
    assert_eq!(
        bytes_exceed,
        Err(FilesystemPortError::OutputBytesExceedDeclaredMaximum {
            actual_bytes: 32_u64,
            max_output_bytes: 16_u64,
        })
    );
    assert_eq!(
        merkle_mismatch,
        Err(FilesystemPortError::OutputMerkleRootFormMismatch {
            expected_form: None,
            actual_form: Some(unexpected_root.form()),
        })
    );
    assert_eq!(
        read_bytes_exceed,
        Err(FilesystemPortError::OutputBytesExceedDeclaredMaximum {
            actual_bytes: 20_u64,
            max_output_bytes: 16_u64,
        })
    );
    assert_eq!(
        read_merkle_mismatch,
        Err(FilesystemPortError::OutputMerkleRootFormMismatch {
            expected_form: None,
            actual_form: Some(unexpected_root.form()),
        })
    );
    assert_eq!(
        FilesystemOperationOutput::DirectoryEnsured {
            created_directory: true,
            staging_directory_ensured: false,
        }
        .operation_kind(),
        FilesystemOperationKind::EnsureScopedDirectory
    );
    assert_eq!(
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent).operation_kind(),
        FilesystemOperationKind::ReadCommittedEntry
    );
    assert_eq!(
        FilesystemOperationOutput::AtomicWriteCommitted(build_filesystem_atomic_write_outcome(
            Default::default()
        ))
        .operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert_eq!(
        FilesystemOperationOutput::ProvisionalWriteFinalized {
            provisional_staging_key: build_staging_temp_key_descriptor(Default::default()),
            retired_backup_file: true,
        }
        .operation_kind(),
        FilesystemOperationKind::FinalizeProvisionalWrite
    );
    assert_eq!(
        FilesystemOperationOutput::ProvisionalWriteCompensated {
            provisional_staging_key: build_staging_temp_key_descriptor(Default::default()),
            rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
            restored_or_removed: true,
        }
        .operation_kind(),
        FilesystemOperationKind::CompensateProvisionalWrite
    );
    assert_eq!(
        FilesystemOperationOutput::ScopedEntryRemoved {
            existed_prior_to_removal: false,
        }
        .operation_kind(),
        FilesystemOperationKind::RemoveScopedEntry
    );
    assert_eq!(polled, std::task::Poll::Ready(Ok(valid_output.clone())));
    assert_eq!(valid_output.output_form(), write_output_form);
    assert_eq!(
        valid_output.applied_permission(),
        PrincipalPermissionFormDescriptor::FileReadWrite
    );
    assert_eq!(
        valid_output.target_path().holder_scope(),
        FilesystemHolderScope::ConfigurationStore
    );
} // filesystem_output_enforces_form_agreement_and_dispatches_via_boxed_port
