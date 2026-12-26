//! Unit tests for `FinalizeProvisionalWrite`, `CompensateProvisionalWrite`, `RemoveScopedEntry`, and post-commit ambiguous/settled failures on [`super::FilesystemPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemPathFormDescriptor, FilesystemStagePlanParams, FilesystemStagePlanParamsOverrides,
    PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_finality_declaration, build_filesystem_input_slot_forms,
    build_filesystem_stage_plan_params,
};
use crate::error::{
    FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition, FilesystemStageErrorContext,
    FilesystemStageErrorContextNewParams, FilesystemStageOperationContext,
    FilesystemStageScopeContext,
};
use crate::port::{
    CompensableRollbackMode, FilesystemFreshInputOverrides, FilesystemFreshOperationDirective,
    FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy, FilesystemOperationOutput,
    FilesystemOutput, FilesystemPortCallParamsOverrides, FilesystemPortCallPayload,
    FilesystemPortCallPayloadOverrides, FilesystemReadContent, FilesystemReadOutcome,
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayloadOverrides, IFilesystemPort, ProvisionalBackupOutcome,
    ScopedRelativePathOverrides, build_filesystem_fresh_input, build_filesystem_port_call_params,
    build_filesystem_port_call_payload, build_filesystem_target_path,
    build_filesystem_write_payload, build_scoped_relative_path,
};

use super::test_harness::{
    assert_post_custody_member_error, assert_pre_custody_member_error, poll_ready,
};
use super::{
    FilesystemSubstituteState, SubstituteFilesystemMemberError,
    TransitionFilesystemSubstituteStateParamsOverrides,
    TransitionFilesystemSubstituteStatePayloadOverrides, build_filesystem_port_substitute,
    build_transition_filesystem_substitute_state_params,
    build_transition_filesystem_substitute_state_payload,
};

/// Covers: SI-05@v3, PR-04@v3, BRANCH-INVOKE-FINALIZE-COMPENSATE-AND-REMOVE, BRANCH-INVOKE-OUTER-POST-COMMIT-AMBIGUOUS-OR-SETTLED-FAILURE@v2
/// Contract: ProvisionalBackupSwap writes create .bak snapshots retired by FinalizeProvisionalWrite or restored by CompensateProvisionalWrite; RemoveScopedEntry removes files and refuses non-empty directories; post-commit AmbiguousCrashAfterRenameBeforeConfirmation and SettledPostCommitSyncFailure persist state before returning their exact post-custody errors.
/// Arrange: ConfigurationStore substitute with ProvisionalBackupSwap write, finalize, compensate, remove, and read plans.
/// Act: write v1, overwrite with v2 (creating .bak), compensate to restore v1, overwrite with v3 and finalize .bak, test non-empty directory removal refusal, and execute writes under AmbiguousCrashAfterRenameBeforeConfirmation and SettledPostCommitSyncFailure.
/// Assert: rollback restores v1 bytes, finalize retires .bak, non-empty directory removal returns NonEmptyDirectoryRemovalRefused, and both post-commit failure states persist bytes on disk while returning AmbiguousInFlightFailure / SettledPostEffectFailure with no recovered inputs.
#[test]
fn provisional_finalize_compensate_remove_and_post_commit_failures_behave_deterministically() {
    // Arrange
    let swap_plan: FilesystemStagePlanParams =
        build_filesystem_stage_plan_params(Default::default());
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        replacement_policy: Some(AtomicTargetReplacementPolicy::ProvisionalBackupSwap),
        ..Default::default()
    });
    let sub = build_filesystem_port_substitute(Default::default());
    let file_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/provisional.toml".to_owned()),
            }),
        }),
    });
    let dir_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs".to_owned()),
            }),
        }),
    });
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        max_relative_depth: 4,
    };
    let resumable_finality =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            ..Default::default()
        });
    let finalize_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::FinalizeProvisionalWrite),
        ..Default::default()
    });
    let compensate_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::CompensateProvisionalWrite),
        ..Default::default()
    });
    let remove_dir_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                target_path_form: Some(path_form),
                principal_permission_form: Some(
                    PrincipalPermissionFormDescriptor::DirectoryExclusive,
                ),
                atomic_write_form: Some(None),
                single_use_input_form: Some(None),
                merkle_root_form: Some(None),
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(
            resumable_finality,
        )),
        ..Default::default()
    });
    let read_plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        ..Default::default()
    });
    let exec_stage_key = build_execution_stage_idempotency_key(Default::default());
    let stage_key = exec_stage_key.into_stage_idempotency_key();
    let finalizer_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    )
    .into_stage_idempotency_key();
    let comp_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            ..Default::default()
        },
    )
    .into_stage_idempotency_key();
    let token_1 = FencingToken::initial();
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let token_3 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let token_4 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let token_5 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });

    let swap_call_params = build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
        plan_params: Some(swap_plan),
    });
    let v1_payload: FilesystemPortCallPayload =
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(stage_key),
            optional_fencing_token: Some(Some(token_1)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(file_path.clone()),
                    optional_write_payload: Some(Some(build_filesystem_write_payload(
                        FilesystemWritePayloadOverrides {
                            write_form: Some(write_form),
                            content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                                b"version-1".to_vec(),
                            )),
                        },
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let v2_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        optional_fencing_token: Some(Some(token_2)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                target_path: Some(file_path.clone()),
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                            b"version-2".to_vec(),
                        )),
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let v3_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        optional_fencing_token: Some(Some(token_3)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                target_path: Some(file_path.clone()),
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                            b"version-3".to_vec(),
                        )),
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let v4_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        optional_fencing_token: Some(Some(token_4)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                target_path: Some(file_path.clone()),
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                            b"version-4-ambig".to_vec(),
                        )),
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let v5_payload = build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        optional_fencing_token: Some(Some(token_5)),
        envelope: Some(FilesystemInvocationEnvelope::Fresh(
            build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                target_path: Some(file_path.clone()),
                optional_write_payload: Some(Some(build_filesystem_write_payload(
                    FilesystemWritePayloadOverrides {
                        write_form: Some(write_form),
                        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                            b"version-5-sync".to_vec(),
                        )),
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let w1: FilesystemOutput =
        poll_ready(sub.invoke(swap_call_params, v1_payload)).expect("v1 write succeeds");
    let w2 =
        poll_ready(sub.invoke(swap_call_params, v2_payload)).expect("v2 overwrite backs up v1");
    let w2_key = if let FilesystemOperationOutput::AtomicWriteCommitted(outcome) = w2.detail() {
        assert_eq!(
            outcome.provisional_backup_state(),
            ProvisionalBackupOutcome::BackedUpPriorTarget
        );
        outcome.staging_key().clone()
    } else {
        panic!("expected AtomicWriteCommitted, got {:?}", w2.detail());
    };
    let comp_out = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(compensate_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(comp_key),
            optional_fencing_token: Some(Some(token_1)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::CompensateProvisional {
                        provisional_staging_key: w2_key,
                        rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
                    }),
                    target_path: Some(file_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("compensate restores v1");

    let read_restored = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(read_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(stage_key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    }),
                    target_path: Some(file_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("read restored v1 succeeds");

    let w3 =
        poll_ready(sub.invoke(swap_call_params, v3_payload)).expect("v3 overwrite backs up v1");
    let w3_key = if let FilesystemOperationOutput::AtomicWriteCommitted(outcome) = w3.detail() {
        outcome.staging_key().clone()
    } else {
        panic!("expected AtomicWriteCommitted, got {:?}", w3.detail());
    };
    let fin_out = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(finalize_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(finalizer_key),
            optional_fencing_token: Some(Some(token_1)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::FinalizeProvisional {
                        provisional_staging_key: w3_key,
                    }),
                    target_path: Some(file_path.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("finalize retires .bak");

    let non_empty_err = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(remove_dir_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(stage_key),
            optional_fencing_token: Some(Some(token_1)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::RemoveEntry),
                    target_path: Some(dir_path),
                    principal_permission: Some(
                        PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("non-empty directory removal refused");

    let _ = sub.transition_service_state(
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(
                    FilesystemSubstituteState::AmbiguousCrashAfterRenameBeforeConfirmation,
                ),
            },
        ),
        build_transition_filesystem_substitute_state_payload(
            TransitionFilesystemSubstituteStatePayloadOverrides,
        ),
    );
    let post_ambig = poll_ready(sub.invoke(swap_call_params, v4_payload))
        .expect_err("AmbiguousCrashAfterRenameBeforeConfirmation returns AmbiguousInFlightFailure");

    let _ = sub.transition_service_state(
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(FilesystemSubstituteState::SettledPostCommitSyncFailure),
            },
        ),
        build_transition_filesystem_substitute_state_payload(
            TransitionFilesystemSubstituteStatePayloadOverrides,
        ),
    );
    let post_settled = poll_ready(sub.invoke(swap_call_params, v5_payload))
        .expect_err("SettledPostCommitSyncFailure returns SettledPostEffectFailure");

    let _ = sub.transition_service_state(
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(FilesystemSubstituteState::Healthy),
            },
        ),
        build_transition_filesystem_substitute_state_payload(
            TransitionFilesystemSubstituteStatePayloadOverrides,
        ),
    );
    let read_final = poll_ready(sub.invoke(
        build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
            plan_params: Some(read_plan),
        }),
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(stage_key),
            optional_fencing_token: Some(None),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    directive: Some(FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy: FilesystemMissingEntryPolicy::RefuseWhenMissing,
                        optional_expected_secret_form: None,
                    }),
                    target_path: Some(file_path),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("read post-commit persisted v5 succeeds");

    // Assert
    let cfg_scope_ctx = FilesystemStageScopeContext::IdentityPartitioned {
        holder_scope: FilesystemIdentityHolderScope::Configuration,
        optional_principal_id: None,
    };
    let remove_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: cfg_scope_ctx.clone(),
        operation: FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::RemoveScopedEntry,
            idempotency_key: exec_stage_key,
            optional_fencing_token: Some(token_1),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    let ambig_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: cfg_scope_ctx.clone(),
        operation: FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
            idempotency_key: exec_stage_key,
            optional_fencing_token: Some(token_4),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    let settled_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: cfg_scope_ctx,
        operation: FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
            idempotency_key: exec_stage_key,
            optional_fencing_token: Some(token_5),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    assert!(matches!(
        w1.detail(),
        FilesystemOperationOutput::AtomicWriteCommitted(_)
    ));
    assert!(matches!(
        comp_out.detail(),
        FilesystemOperationOutput::ProvisionalWriteCompensated {
            restored_or_removed: true,
            ..
        }
    ));
    if let FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) =
        read_restored.detail()
    {
        assert_eq!(
            entry.content(),
            &FilesystemReadContent::PublicOrAtRestCiphertext(b"version-1".to_vec())
        );
    } else {
        panic!("expected restored v1, got {:?}", read_restored.detail());
    }
    assert!(matches!(
        fin_out.detail(),
        FilesystemOperationOutput::ProvisionalWriteFinalized {
            retired_backup_file: true,
            ..
        }
    ));
    assert_pre_custody_member_error(
        non_empty_err,
        remove_ctx,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::NonEmptyDirectoryRemovalRefused {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
        },
        None,
        None,
    );
    assert_post_custody_member_error(
        post_ambig,
        ambig_ctx,
        FilesystemPostCustodyDisposition::AmbiguousInFlight,
        SubstituteFilesystemMemberError::UnconfirmedMutationAfterCommit {
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    );
    assert_post_custody_member_error(
        post_settled,
        settled_ctx,
        FilesystemPostCustodyDisposition::SettledPostEffect,
        SubstituteFilesystemMemberError::PostCommitParentSyncFailed {
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    );
    if let FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) =
        read_final.detail()
    {
        assert_eq!(
            entry.content(),
            &FilesystemReadContent::PublicOrAtRestCiphertext(b"version-5-sync".to_vec())
        );
    } else {
        panic!("expected persisted v5, got {:?}", read_final.detail());
    }
} // provisional_finalize_compensate_remove_and_post_commit_failures_behave_deterministically
