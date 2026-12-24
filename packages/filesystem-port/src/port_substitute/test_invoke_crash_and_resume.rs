//! Unit tests for crash-staging states (`CrashAfterStagingBeforeRename`, `CrashAfterPartialStagingWrite`) and `ResumeByKey` promotion/refusal on [`super::FilesystemPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode,
    build_execution_stage_idempotency_key, build_fencing_token,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemStagePlanParamsOverrides,
    StagingTempKeyDescriptorOverrides, build_atomic_write_form_descriptor,
    build_filesystem_finality_declaration, build_filesystem_input_slot_forms,
    build_filesystem_stage_plan_params, build_staging_temp_key_descriptor,
};
use crate::error::{
    FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition, FilesystemStageErrorContext,
    FilesystemStageErrorContextNewParams, FilesystemStageOperationContext,
    FilesystemStageScopeContext,
};
use crate::port::{
    FilesystemAtomicWriteSettlement, FilesystemFreshInputOverrides, FilesystemInvocationEnvelope,
    FilesystemOperationOutput, FilesystemPortCallParamsOverrides,
    FilesystemPortCallPayloadOverrides, FilesystemResumeInputOverrides,
    FilesystemResumeOperationDirective, FilesystemTargetPathOverrides, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayloadOverrides, IFilesystemPort,
    ScopedRelativePathOverrides, build_filesystem_fresh_input, build_filesystem_port_call_params,
    build_filesystem_port_call_payload, build_filesystem_resume_input,
    build_filesystem_target_path, build_filesystem_write_payload, build_scoped_relative_path,
};

use super::test_harness::{
    assert_post_custody_member_error, assert_pre_custody_member_error, poll_ready,
};
use super::{
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteState,
    SubstituteFilesystemMemberError, TransitionFilesystemSubstituteStateParamsOverrides,
    TransitionFilesystemSubstituteStatePayloadOverrides, build_filesystem_port_substitute,
    build_transition_filesystem_substitute_state_params,
    build_transition_filesystem_substitute_state_payload,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-ATOMIC-WRITE-FRESH-CRASH-DURING-OR-AFTER-STAGING, BRANCH-INVOKE-ATOMIC-WRITE-RESUME-BY-KEY
/// Contract: CrashAfterStagingBeforeRename writes complete promotable .tmp promoted on ResumeByKey; CrashAfterPartialStagingWrite writes partial corrupted .tmp refused on ResumeByKey; missing .tmp converges when committed target matches or refuses when both are absent.
/// Arrange: ConfigurationStore substitute transitioning across CrashAfterStagingBeforeRename, CrashAfterPartialStagingWrite, and Healthy.
/// Act: execute Fresh writes under both crash states, then ResumeByKey for complete .tmp, partial .tmp, already-committed target, and absent target.
/// Assert: complete .tmp promotes to PromotedStagedTempOnResume, partial .tmp refuses with CorruptedOrMismatchedStagedTemp, committed target converges as IdempotentExistingTargetMatched, and missing both refuses with MissingStagedTempAndCommittedTargetOnResume.
#[test]
fn crash_staging_and_resume_by_key_promote_or_refuse_deterministically() {
    // Arrange
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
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
                ..Default::default()
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
        ..Default::default()
    });
    let sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            initial_state: Some(FilesystemSubstituteState::CrashAfterStagingBeforeRename),
            ..Default::default()
        });
    let exec_key = build_execution_stage_idempotency_key(Default::default());
    let key = exec_key.into_stage_idempotency_key();
    let token_1 = FencingToken::initial();
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let token_3 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let staging_key_1 = build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
        idempotency_key: Some(key),
        fencing_token: Some(token_1),
    });
    let staging_key_2 = build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
        idempotency_key: Some(key),
        fencing_token: Some(token_2),
    });
    let staging_key_absent = build_staging_temp_key_descriptor(StagingTempKeyDescriptorOverrides {
        idempotency_key: Some(key),
        fencing_token: Some(token_3),
    });
    let path_complete = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/complete.toml".to_owned()),
            }),
        }),
    });
    let path_partial = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/partial.toml".to_owned()),
            }),
        }),
    });
    let path_absent = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 4,
            relative_path: build_scoped_relative_path(ScopedRelativePathOverrides {
                raw_relative_path: Some("configs/missing.toml".to_owned()),
            }),
        }),
    });
    let call_params = build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
        plan_params: Some(write_plan),
    });

    // Act
    let crash_complete = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_1)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(path_complete.clone()),
                    optional_write_payload: Some(Some(build_filesystem_write_payload(
                        FilesystemWritePayloadOverrides {
                            write_form: Some(write_form),
                            content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                                b"complete-staged-bytes".to_vec(),
                            )),
                        },
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("CrashAfterStagingBeforeRename returns AmbiguousInFlightFailure");

    let _ = sub.transition_service_state(
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(FilesystemSubstituteState::CrashAfterPartialStagingWrite),
            },
        ),
        build_transition_filesystem_substitute_state_payload(
            TransitionFilesystemSubstituteStatePayloadOverrides,
        ),
    );
    let crash_partial = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_2)),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(path_partial.clone()),
                    optional_write_payload: Some(Some(build_filesystem_write_payload(
                        FilesystemWritePayloadOverrides {
                            write_form: Some(write_form),
                            content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
                                b"partial-staged-bytes".to_vec(),
                            )),
                        },
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("CrashAfterPartialStagingWrite returns AmbiguousInFlightFailure");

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

    let resume_complete_directive = FilesystemResumeOperationDirective::AtomicWrite {
        prior_staging_key: staging_key_1.clone(),
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        optional_expected_byte_length: Some(21),
    };
    let promoted = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_2)),
            envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
                build_filesystem_resume_input(FilesystemResumeInputOverrides {
                    directive: Some(resume_complete_directive.clone()),
                    target_path: Some(path_complete.clone()),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("complete .tmp promotes cleanly on ResumeByKey");

    let converged_again = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_3)),
            envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
                build_filesystem_resume_input(FilesystemResumeInputOverrides {
                    directive: Some(resume_complete_directive),
                    target_path: Some(path_complete),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect("absent .tmp with matching committed target converges");

    let partial_refused = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_3)),
            envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
                build_filesystem_resume_input(FilesystemResumeInputOverrides {
                    directive: Some(FilesystemResumeOperationDirective::AtomicWrite {
                        prior_staging_key: staging_key_2.clone(),
                        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                        optional_expected_byte_length: Some(20),
                    }),
                    target_path: Some(path_partial),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("partial corrupted .tmp refused on ResumeByKey");

    let missing_both_refused = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(token_3)),
            envelope: Some(FilesystemInvocationEnvelope::ResumeByKey(
                build_filesystem_resume_input(FilesystemResumeInputOverrides {
                    directive: Some(FilesystemResumeOperationDirective::AtomicWrite {
                        prior_staging_key: staging_key_absent.clone(),
                        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
                        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                        optional_expected_byte_length: None,
                    }),
                    target_path: Some(path_absent),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("missing .tmp and target refused on ResumeByKey");

    // Assert
    let cfg_scope_ctx = FilesystemStageScopeContext::IdentityPartitioned {
        holder_scope: FilesystemIdentityHolderScope::Configuration,
        optional_principal_id: None,
    };
    let ctx_t1 = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: cfg_scope_ctx.clone(),
        operation: FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
            idempotency_key: exec_key,
            optional_fencing_token: Some(token_1),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    let ctx_t2 = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: cfg_scope_ctx.clone(),
        operation: FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
            idempotency_key: exec_key,
            optional_fencing_token: Some(token_2),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    let ctx_t3 = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: cfg_scope_ctx,
        operation: FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
            idempotency_key: exec_key,
            optional_fencing_token: Some(token_3),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    assert_post_custody_member_error(
        crash_complete,
        ctx_t1,
        FilesystemPostCustodyDisposition::AmbiguousInFlight,
        SubstituteFilesystemMemberError::InterruptedAfterStagingBeforeRename {
            staging_key: staging_key_1,
        },
    );
    assert_post_custody_member_error(
        crash_partial,
        ctx_t2,
        FilesystemPostCustodyDisposition::AmbiguousInFlight,
        SubstituteFilesystemMemberError::InterruptedDuringPartialStagingWrite {
            staging_key: staging_key_2.clone(),
        },
    );
    if let FilesystemOperationOutput::AtomicWriteCommitted(outcome) = promoted.detail() {
        assert_eq!(
            outcome.settlement_kind(),
            FilesystemAtomicWriteSettlement::PromotedStagedTempOnResume
        );
        assert_eq!(outcome.committed_byte_length(), 21);
    } else {
        panic!(
            "expected PromotedStagedTempOnResume, got {:?}",
            promoted.detail()
        );
    }
    if let FilesystemOperationOutput::AtomicWriteCommitted(outcome) = converged_again.detail() {
        assert_eq!(
            outcome.settlement_kind(),
            FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched
        );
    } else {
        panic!(
            "expected IdempotentExistingTargetMatched, got {:?}",
            converged_again.detail()
        );
    }
    assert_pre_custody_member_error(
        partial_refused,
        ctx_t3.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::CorruptedOrMismatchedStagedTemp {
            staging_key: staging_key_2,
        },
        None,
        None,
    );
    assert_pre_custody_member_error(
        missing_both_refused,
        ctx_t3,
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::MissingStagedTempAndCommittedTargetOnResume {
            staging_key: staging_key_absent,
        },
        None,
        None,
    );
} // crash_staging_and_resume_by_key_promote_or_refuse_deterministically
