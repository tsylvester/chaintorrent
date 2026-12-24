//! Unit tests for outer-edge pre-effect service states, single-use move recovery, and setting-named telemetry on [`super::FilesystemPortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, OutputSlotCustodyMode, build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides,
    FilesystemDeclarationOverrides, FilesystemEffectDeclaration,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemInputSlotFormsOverrides, FilesystemOperationKind,
    FilesystemStagePlanParamsOverrides, build_atomic_write_form_descriptor,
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
    FilesystemFreshInputOverrides, FilesystemInvocationEnvelope, FilesystemPortCallParamsOverrides,
    FilesystemPortCallPayloadOverrides, FilesystemSingleUseToken, FilesystemWriteContent,
    FilesystemWritePayloadOverrides, IFilesystemPort, build_filesystem_fresh_input,
    build_filesystem_port_call_params, build_filesystem_port_call_payload,
    build_filesystem_target_path, build_filesystem_write_payload,
};

use super::test_harness::{assert_pre_custody_member_error, poll_ready};
use super::{
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteState,
    SubstituteFilesystemMemberError, TransitionFilesystemSubstituteStateParamsOverrides,
    TransitionFilesystemSubstituteStatePayloadOverrides, build_filesystem_port_substitute,
    build_transition_filesystem_substitute_state_params,
    build_transition_filesystem_substitute_state_payload,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-INVOKE-OUTER-PRE-EFFECT-IO-UNAVAILABLE@v2, BRANCH-INVOKE-OUTER-PRE-EFFECT-PRINCIPAL-DENIED@v2, BRANCH-INVOKE-OUTER-DEADLINE-ELAPSED-BEFORE-EFFECT@v2
/// Contract: outer-edge pre-effect states (PreEffectIoUnavailable, PreEffectPrincipalAccessDenied, DeadlineElapsedBeforeEffect) refuse invocation without mutating state, recover all single-use and custody-secret wrappers by move, and emit span and setting-named telemetry.
/// Arrange: ConfigurationStore substitute with a single-use AtomicWrite plan transitioned through PreEffectIoUnavailable, PreEffectPrincipalAccessDenied, and DeadlineElapsedBeforeEffect.
/// Act: invoke IFilesystemPort::invoke in each outer-edge state, arming telemetry capture via telemetry_capture::capture::arm on DeadlineElapsedBeforeEffect.
/// Assert: each state returns its exact disposition and downcastable member error with intact recovered SingleUseWrapper, and DeadlineElapsedBeforeEffect emits span "filesystem_substitute_invoke" plus "plan_params.call_deadline_millis".
#[test]
fn outer_pre_effect_states_refuse_recover_inputs_and_emit_telemetry() {
    // Arrange
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 8,
    };
    let write_form = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
        optional_single_use_input: Some(Some(su_form)),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicSingleUseClaimOnce),
        max_payload_bytes: Some(2_048),
        ..Default::default()
    });
    let resumable = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        ..Default::default()
    });
    let plan = build_filesystem_stage_plan_params(FilesystemStagePlanParamsOverrides {
        expected_input_forms: Some(build_filesystem_input_slot_forms(
            FilesystemInputSlotFormsOverrides {
                atomic_write_form: Some(Some(write_form)),
                single_use_input_form: Some(Some(su_form)),
                ..Default::default()
            },
        )),
        effect_declaration: Some(FilesystemEffectDeclaration::Irreversible(resumable)),
        max_io_bytes: Some(2_048),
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
            initial_state: Some(FilesystemSubstituteState::PreEffectIoUnavailable),
            ..Default::default()
        });
    let target_path = build_filesystem_target_path(Default::default());
    let exec_key = build_execution_stage_idempotency_key(Default::default());
    let key = exec_key.into_stage_idempotency_key();
    let call_params = build_filesystem_port_call_params(FilesystemPortCallParamsOverrides {
        plan_params: Some(plan),
    });
    let wp = build_filesystem_write_payload(FilesystemWritePayloadOverrides {
        write_form: Some(write_form),
        content: Some(FilesystemWriteContent::PublicOrAtRestCiphertext(
            b"payload".to_vec(),
        )),
    });
    let su_io = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x11; 8])),
    });
    let su_io_exp_outer = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x11; 8])),
    });
    let su_io_exp_ext = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x11; 8])),
    });
    let su_acl = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x22; 8])),
    });
    let su_acl_exp_outer = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x22; 8])),
    });
    let su_acl_exp_ext = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x22; 8])),
    });
    let su_dl = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x33; 8])),
    });
    let su_dl_exp_outer = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x33; 8])),
    });
    let su_dl_exp_ext = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_form),
        material: Some(SingleUseMaterial::Public(vec![0x33; 8])),
    });

    // Act
    let err_io = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(target_path.clone()),
                    optional_write_payload: Some(Some(wp.clone())),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(su_io))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("PreEffectIoUnavailable refuses call");

    let _ = sub.transition_service_state(
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(FilesystemSubstituteState::PreEffectPrincipalAccessDenied),
            },
        ),
        build_transition_filesystem_substitute_state_payload(
            TransitionFilesystemSubstituteStatePayloadOverrides,
        ),
    );
    let err_acl = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(target_path.clone()),
                    optional_write_payload: Some(Some(wp.clone())),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(
                        su_acl,
                    ))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("PreEffectPrincipalAccessDenied refuses call");

    let _ = sub.transition_service_state(
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(FilesystemSubstituteState::DeadlineElapsedBeforeEffect),
            },
        ),
        build_transition_filesystem_substitute_state_payload(
            TransitionFilesystemSubstituteStatePayloadOverrides,
        ),
    );
    let guard = arm(ArmCaptureParams {
        targets: vec!["filesystem_port::port_substitute".to_owned()],
        max_records: 16,
    });
    let err_deadline = poll_ready(sub.invoke(
        call_params,
        build_filesystem_port_call_payload(FilesystemPortCallPayloadOverrides {
            idempotency_key: Some(key),
            optional_fencing_token: Some(Some(FencingToken::initial())),
            envelope: Some(FilesystemInvocationEnvelope::Fresh(
                build_filesystem_fresh_input(FilesystemFreshInputOverrides {
                    target_path: Some(target_path),
                    optional_write_payload: Some(Some(wp)),
                    optional_single_use_token: Some(Some(FilesystemSingleUseToken::Wrapper(su_dl))),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("DeadlineElapsedBeforeEffect refuses call");
    let telemetry = guard.finish();

    // Assert
    let expected_ctx = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope: FilesystemStageScopeContext::IdentityPartitioned {
            holder_scope: FilesystemIdentityHolderScope::Configuration,
            optional_principal_id: None,
        },
        operation: FilesystemStageOperationContext::KeyedMutation {
            operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
            idempotency_key: exec_key,
            optional_fencing_token: Some(FencingToken::initial()),
        },
        optional_member_identifier: Some(FilesystemIdentifier::Os),
    });
    assert_pre_custody_member_error(
        err_io,
        expected_ctx.clone(),
        FilesystemPreCustodyDisposition::PreEffectFailure,
        SubstituteFilesystemMemberError::StorageVolumeUnavailable {
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_io_exp_outer,
                    optional_custody_secret_payload: None,
                },
            },
        )),
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_io_exp_ext,
                    optional_custody_secret_payload: None,
                },
            },
        )),
    );
    assert_pre_custody_member_error(
        err_acl,
        expected_ctx.clone(),
        FilesystemPreCustodyDisposition::ValueRefusal,
        SubstituteFilesystemMemberError::PrincipalPermissionDenied {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_acl_exp_outer,
                    optional_custody_secret_payload: None,
                },
            },
        )),
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_acl_exp_ext,
                    optional_custody_secret_payload: None,
                },
            },
        )),
    );
    assert_pre_custody_member_error(
        err_deadline,
        expected_ctx,
        FilesystemPreCustodyDisposition::PreEffectFailure,
        SubstituteFilesystemMemberError::CallDeadlineElapsedBeforeEffect {
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
            deadline_millis: 5_000,
        },
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_dl_exp_outer,
                    optional_custody_secret_payload: None,
                },
            },
        )),
        Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper: su_dl_exp_ext,
                    optional_custody_secret_payload: None,
                },
            },
        )),
    );
    assert!(telemetry.spans.iter().any(|s| {
        s.name == "filesystem_substitute_invoke"
            && s.field("substitute_state") == Some("deadline_elapsed_before_effect")
    }));
    assert!(
        telemetry
            .events
            .iter()
            .any(|e| e.field("setting") == Some("plan_params.call_deadline_millis"))
    );
} // outer_pre_effect_states_refuse_recover_inputs_and_emit_telemetry
