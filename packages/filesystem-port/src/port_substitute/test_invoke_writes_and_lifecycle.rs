//! Unit tests for `Fresh` `AtomicTempThenRenameWrite` staging, rename, idempotent convergence, and conflict refusals on [`super::FilesystemPortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode,
    build_execution_stage_idempotency_key, build_fencing_token,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides,
    FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParamsOverrides,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_finality_declaration,
    build_filesystem_input_slot_forms, build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemNonEmptyStageRecovery, FilesystemPreCustodyDisposition, FilesystemRecoveredInputs,
    FilesystemStageErrorContext, FilesystemStageErrorContextNewParams,
    FilesystemStageOperationContext, FilesystemStageRecoveredInputsParams,
    FilesystemStageScopeContext,
};
use crate::port::{
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemFreshInputOverrides,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemOperationOutput,
    FilesystemPortCallParamsOverrides, FilesystemPortCallPayloadOverrides,
    FilesystemSingleUseToken, FilesystemTargetPathOverrides, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayloadOverrides, IFilesystemPort,
    ProvisionalBackupOutcome, ScopedRelativePathOverrides, StagingArtifactRole,
    build_filesystem_fresh_input, build_filesystem_port_call_params,
    build_filesystem_port_call_payload, build_filesystem_target_path,
    build_filesystem_write_payload, build_scoped_relative_path,
};

use super::test_harness::{assert_pre_custody_member_error, poll_ready};
use super::{
    ContractStagingArtifactObservation, FilesystemPortSubstituteConstructorParamsOverrides,
    IFilesystemPortContractFixtureController, InspectContractStagingArtifactParamsOverrides,
    InspectContractStagingArtifactPayloadOverrides, SubstituteFilesystemMemberError,
    build_filesystem_port_substitute, build_inspect_contract_staging_artifact_params,
    build_inspect_contract_staging_artifact_payload,
};

/// Covers: SI-05@v3, PR-04@v3, BRANCH-INVOKE-ATOMIC-WRITE-FRESH-TARGET-CONFLICT-OR-IDEMPOTENT-MATCH, BRANCH-INVOKE-ATOMIC-WRITE-FRESH-STAGED-AND-RENAMED
/// Contract: Fresh AtomicTempThenRenameWrite stages and renames into place, converges idempotently on identical CreateOrIdempotentMatch payloads, refuses divergent CreateOrIdempotentMatch payloads and existing Directory targets with ValueRefusal and intact input recovery.
/// Arrange: ConfigurationStore substitute with CreateOrIdempotentMatch write plan admitting a SingleUseWrapper, one committed directory path, and one regular file path.
/// Act: write new regular file, replay identical payload, attempt divergent payload, and attempt write onto existing directory.
/// Assert: initial write yields StagedAndRenamed with zero residual .tmp, replay yields IdempotentExistingTargetMatched, divergent write returns ImmutableTargetAlreadyOccupied with recovered token, and directory write returns EntryKindConflict with recovered token.
#[test]
fn fresh_atomic_write_stages_renames_converges_idempotently_and_refuses_conflicts() {
    // Arrange
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 8,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        optional_single_use_input: Some(Some(su_form)),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
        max_payload_bytes: Some(4_096),
        ..Default::default()
    });
    let resumable = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        ..Default::default()
    });
    let write_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                ..Default::default()
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
        max_io_bytes: Some(4_096),
        ..Default::default()
    });
    let decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        admitted_atomic_write_forms: Some(BTreeSet::from([write_form])),
        admitted_single_use_forms: Some(BTreeSet::from([su_form])),
        ..Default::default()
    });
    let sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        });
    let file_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/app.toml".to_owned()),
            }),
        }),
    });
    let dir_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/subdir".to_owned()),
            }),
        }),
    });
    let dir_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::EnsureScopedDirectory),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(FilesystemPathFormDescriptor::NamedRelativeEntry {
                    holder_scope: FilesystemHolderScope::ConfigurationStore,
                    max_relative_depth: 4,
                }),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::DirectoryExclusive,
                ),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
        max_io_bytes: Some(0),
        ..Default::default()
    });
    let exec_key = build_execution_stage_idempotency_key(Default::default());
    let key = exec_key.into_stage_idempotency_key();
    let token_1 = FencingToken::initial();
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let token_3 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let token_4 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let _ = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(dir_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_1)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::EnsureDirectory),
                    target_path: Some(dir_path.clone()),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("directory creation succeeds");

    let write_call_params = build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
        plan_params: Some(write_plan),
    });
    let v1_wp = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(write_form),
        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
            b"immutable-payload-v1".to_vec(),
        )),
    });
    let v2_wp = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(write_form),
        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
            b"divergent-payload-v2".to_vec(),
        )),
    });
    let dir_wp = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(write_form),
        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
            b"file-over-dir".to_vec(),
        )),
    });
    let su_first = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x55; 8])),
    });
    let su_replay = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x55; 8])),
    });
    let su_div = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x55; 8])),
    });
    let su_div_exp_outer = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x55; 8])),
    });
    let su_div_exp_ext = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x55; 8])),
    });
    let su_dir = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x55; 8])),
    });
    let su_dir_exp_outer = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x55; 8])),
    });
    let su_dir_exp_ext = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x55; 8])),
    });

    // Act
    let first = poll_ready(sub.invoke(
        write_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_1)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(file_path.clone()),
                    optional_write_payload: Some(Some(v1_wp.clone())),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
                        su_first,
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("initial write succeeds");
    let first_staging_key =
        if let FilesystemOperationOutput::AtomicWriteCommitted(outcome) = first.detail() {
            outcome.staging_key().clone()
        } else {
            panic!("expected AtomicWriteCommitted");
        };
    let tmp_after_first = poll_ready(sub.inspect_staging_artifact(
        build_inspect_contract_staging_artifact_params(
            InspectContractStagingArtifactParamsOverrides {
                staging_key: Some(first_staging_key),
                artifact_role: Some(StagingArtifactRole::StagingTemp),
            },
        ),
        build_inspect_contract_staging_artifact_payload(
            InspectContractStagingArtifactPayloadOverrides,
        ),
    ))
    .expect("inspect .tmp succeeds");
    let replay = poll_ready(sub.invoke(
        write_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_2)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(file_path.clone()),
                    optional_write_payload: Some(Some(v1_wp)),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
                        su_replay,
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("identical replay converges idempotently");
    let divergent_err = poll_ready(sub.invoke(
        write_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_3)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(file_path),
                    optional_write_payload: Some(Some(v2_wp)),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
                        su_div,
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("divergent CreateOrIdempotentMatch payload refused");
    let dir_conflict_err = poll_ready(sub.invoke(
        write_call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_4)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(dir_path),
                    optional_write_payload: Some(Some(dir_wp)),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
                        su_dir,
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("write over existing directory refused");

    // Assert
    if let FilesystemOperationOutput::AtomicWriteCommitted(outcome) = first.detail() {
        assert_eq!(
            outcome.settlement_kind(),
            FilesystemAtomicWriteSettlement::StagedAndRenamed
        );
        assert_eq!(
            outcome.provisional_backup_state(),
            ProvisionalBackupOutcome::NotApplicable
        );
        assert!(outcome.optional_single_use_commit_receipt().is_some());
    } else {
        panic!("expected AtomicWriteCommitted, got {:?}", first.detail());
    }
    assert_eq!(tmp_after_first, ContractStagingArtifactObservation::Absent);
    if let FilesystemOperationOutput::AtomicWriteCommitted(outcome) = replay.detail() {
        assert_eq!(
            outcome.settlement_kind(),
            FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched
        );
    } else {
        panic!(
            "expected IdempotentExistingTargetMatched, got {:?}",
            replay.detail()
        );
    }
    let cfg_scope_ctx = FilesystemStageScopeContext::IdentityPartitioned {
        holder_scope: FilesystemIdentityHolderScope::Configuration,
        optional_principal_id: None,
    };
    assert_pre_custody_member_error(
        divergent_err,
        FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
            scope: cfg_scope_ctx.clone(),
            operation: FilesystemStageOperationContext::KeyedMutation {
                operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
                idempotency_key: exec_key,
                optional_fencing_token: Some(token_3),
            },
            optional_member_identifier: Some(FilesystemIdentifier::Os),
        }),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::ImmutableTargetAlreadyOccupied {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
        },
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_div_exp_outer,
                    optional_custody_secret_payload: None,
                },
            },
        )),
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_div_exp_ext,
                    optional_custody_secret_payload: None,
                },
            },
        )),
    );
    assert_pre_custody_member_error(
        dir_conflict_err,
        FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
            scope: cfg_scope_ctx,
            operation: FilesystemStageOperationContext::KeyedMutation {
                operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
                idempotency_key: exec_key,
                optional_fencing_token: Some(token_4),
            },
            optional_member_identifier: Some(FilesystemIdentifier::Os),
        }),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::EntryKindConflict {
            expected: FilesystemEntryKind::RegularFile,
            actual: FilesystemEntryKind::Directory,
        },
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_dir_exp_outer,
                    optional_custody_secret_payload: None,
                },
            },
        )),
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_dir_exp_ext,
                    optional_custody_secret_payload: None,
                },
            },
        )),
    );
} // fresh_atomic_write_stages_renames_converges_idempotently_and_refuses_conflicts
