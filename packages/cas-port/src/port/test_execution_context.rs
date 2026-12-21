//! Unit tests for `CasInvocationEnvelope` inspection and consuming single-use extraction, and `CasCallPayload::validate_execution_context` in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};

use crate::declaration::{
    CasOperationDeclaration, CasPrimaryExecutionScopeProfile, CasPrimaryIrreversibleOperationKind,
    CasReadOnlyOperationKind, CasValidOperationDeclarationParams,
    CasValidPrimaryIrreversibleParamsOverrides, CasValidReadOnlyOperationParams,
    build_cas_valid_primary_irreversible_params,
};
use crate::error::CasTicketEligibleRefusalDetail;

use super::interface::{
    CasInvocationEnvelope, CasInvocationEnvelopeKind, CasPreEffectContextRefusal,
};
use super::mock::{
    CasCallPayloadOverrides, CasInputOverrides, build_cas_call_payload, build_cas_input,
    build_cas_validate_execution_context_params,
};

/// Covers: PR-04, PR-05, BRANCH-ENVELOPE-FRESH-INSPECT-AND-EXTRACT, BRANCH-ENVELOPE-RESUME-INSPECT-AND-EXTRACT
/// Contract: CasInvocationEnvelope::Fresh reports Fresh, borrows Some(&CasInput), and moves out Option<SingleUseWrapper> across CasInput, CasInvocationEnvelope, and CasCallPayload; ResumeByKey reports ResumeByKey, None for as_fresh, and None for single-use extraction.
/// Arrange: Fresh CasCallPayload carrying a PublicUnscoped SingleUseWrapper and a ResumeByKey CasCallPayload.
/// Act: inspect kind() and as_fresh(), then consume via into_unconsumed_single_use_ticket.
/// Assert: Fresh returns Fresh, Some(&CasInput), and Some(expected_ticket); ResumeByKey returns ResumeByKey, None, and None.
#[test]
fn invocation_envelope_inspection_and_single_use_move_extraction_cover_fresh_and_resume() {
    // Arrange
    let expected_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: None,
            material: Some(SingleUseMaterial::Public(vec![0x5E_u8; 16])),
        });
    let fresh_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::Fresh(Box::new(build_cas_input(
            CasInputOverrides {
                operation_input: None,
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Public(vec![0x5E_u8; 16])),
                    },
                ))),
            },
        )))),
        ..Default::default()
    });
    let resume_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let fresh_kind = fresh_payload.envelope.kind();
    let fresh_has_input = fresh_payload.envelope.as_fresh().is_some();
    let fresh_ticket = fresh_payload.into_unconsumed_single_use_ticket();
    let resume_kind = resume_payload.envelope.kind();
    let resume_has_input = resume_payload.envelope.as_fresh().is_some();
    let resume_ticket = resume_payload.into_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(fresh_kind, CasInvocationEnvelopeKind::Fresh);
    assert!(fresh_has_input);
    assert_eq!(fresh_ticket, Some(expected_ticket));
    assert_eq!(resume_kind, CasInvocationEnvelopeKind::ResumeByKey);
    assert!(!resume_has_input);
    assert_eq!(resume_ticket, None);
} // invocation_envelope_inspection_and_single_use_move_extraction_cover_fresh_and_resume

/// Covers: PR-04, PR-05, PR-06, BRANCH-EXECUTION-CONTEXT-REFUSE-SAGA-RUN-SCOPE, BRANCH-EXECUTION-CONTEXT-REFUSE-UNADMITTED-EXECUTION-SCOPE, BRANCH-EXECUTION-CONTEXT-REFUSE-READ-ONLY-RESUME, BRANCH-EXECUTION-CONTEXT-REFUSE-READ-ONLY-FENCING-TOKEN, BRANCH-EXECUTION-CONTEXT-VALID
/// Contract: CasCallPayload::validate_execution_context refuses SagaRun scope, unadmitted execution scopes on both read-only and mutating declarations, ResumeByKey on read-only operations, and Some(FencingToken) on read-only operations, while admitting valid narrowed ExecutionStageIdempotencyKey contexts.
/// Arrange: ServeHit, InspectCachePolicy, and CommitArtifact (StageExecutionOnly) CasOperationDeclaration fixtures paired with SagaRun, SagaFinalizer, InnerFamilyCall, ResumeByKey, fencing-token, and valid Fresh/Resume payloads.
/// Act: evaluate validate_execution_context across all refusal and admission fixtures.
/// Assert: each refusal returns the exact CasPreEffectContextRefusal variant and valid read-only and mutating payloads return Ok(ExecutionStageIdempotencyKey).
#[test]
fn validate_execution_context_enforces_scope_read_only_resume_and_fencing_token_rules() {
    // Arrange
    let serve_decl =
        CasOperationDeclaration::from_valid(CasValidOperationDeclarationParams::ReadOnly {
            operation: CasReadOnlyOperationKind::ServeHit,
            params: CasValidReadOnlyOperationParams {
                can_raise_post_admission_refusal: true,
            },
        });
    let inspect_decl =
        CasOperationDeclaration::from_valid(CasValidOperationDeclarationParams::ReadOnly {
            operation: CasReadOnlyOperationKind::InspectCachePolicy,
            params: CasValidReadOnlyOperationParams {
                can_raise_post_admission_refusal: true,
            },
        });
    let stage_only_commit_decl = CasOperationDeclaration::from_valid(
        CasValidOperationDeclarationParams::PrimaryIrreversible {
            operation: CasPrimaryIrreversibleOperationKind::CommitArtifact,
            params: build_cas_valid_primary_irreversible_params(
                CasValidPrimaryIrreversibleParamsOverrides {
                    execution_scope_profile: Some(
                        CasPrimaryExecutionScopeProfile::StageExecutionOnly,
                    ),
                    ..Default::default()
                },
            ),
        },
    );
    let saga_run_payload = build_cas_call_payload(CasCallPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let read_only_finalizer_payload = build_cas_call_payload(CasCallPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mutating_unadmitted_payload = build_cas_call_payload(CasCallPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let read_only_resume_payload = build_cas_call_payload(CasCallPayloadOverrides {
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let read_only_token_payload = build_cas_call_payload(CasCallPayloadOverrides {
        recovery_fencing_token: Some(Some(FencingToken::initial())),
        ..Default::default()
    });
    let valid_read_only_payload = build_cas_call_payload(CasCallPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                ..Default::default()
            },
        )),
        recovery_fencing_token: Some(None),
        ..Default::default()
    });
    let valid_mutating_resume_payload = build_cas_call_payload(CasCallPayloadOverrides {
        recovery_fencing_token: Some(Some(FencingToken::initial())),
        envelope: Some(CasInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let saga_run_res = saga_run_payload.validate_execution_context(
        build_cas_validate_execution_context_params(&stage_only_commit_decl, Default::default()),
    );
    let ro_finalizer_res = read_only_finalizer_payload.validate_execution_context(
        build_cas_validate_execution_context_params(&serve_decl, Default::default()),
    );
    let mut_unadmitted_res = mutating_unadmitted_payload.validate_execution_context(
        build_cas_validate_execution_context_params(&stage_only_commit_decl, Default::default()),
    );
    let serve_resume_res = read_only_resume_payload.validate_execution_context(
        build_cas_validate_execution_context_params(&serve_decl, Default::default()),
    );
    let inspect_resume_res = read_only_resume_payload.validate_execution_context(
        build_cas_validate_execution_context_params(&inspect_decl, Default::default()),
    );
    let ro_token_res = read_only_token_payload.validate_execution_context(
        build_cas_validate_execution_context_params(&serve_decl, Default::default()),
    );
    let read_only_ok = valid_read_only_payload.validate_execution_context(
        build_cas_validate_execution_context_params(&serve_decl, Default::default()),
    );
    let mutating_ok = valid_mutating_resume_payload.validate_execution_context(
        build_cas_validate_execution_context_params(&stage_only_commit_decl, Default::default()),
    );

    // Assert
    assert_eq!(
        saga_run_res,
        Err(Box::new(CasPreEffectContextRefusal::TicketEligible(
            CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                actual_scope: IdempotencyScopeKind::SagaRun,
            },
        )))
    );
    assert_eq!(
        ro_finalizer_res,
        Err(Box::new(CasPreEffectContextRefusal::TicketEligible(
            CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                actual_scope: IdempotencyScopeKind::SagaFinalizer,
            },
        )))
    );
    assert_eq!(
        mut_unadmitted_res,
        Err(Box::new(CasPreEffectContextRefusal::TicketEligible(
            CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                actual_scope: IdempotencyScopeKind::InnerFamilyCall,
            },
        )))
    );
    assert_eq!(
        serve_resume_res,
        Err(Box::new(CasPreEffectContextRefusal::ReadOnlyResume {
            operation: CasReadOnlyOperationKind::ServeHit,
        }))
    );
    assert_eq!(
        inspect_resume_res,
        Err(Box::new(CasPreEffectContextRefusal::ReadOnlyResume {
            operation: CasReadOnlyOperationKind::InspectCachePolicy,
        }))
    );
    assert_eq!(
        ro_token_res,
        Err(Box::new(CasPreEffectContextRefusal::TicketEligible(
            CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                actual_scope: IdempotencyScopeKind::StageExecution,
            },
        )))
    );
    assert_eq!(
        read_only_ok.map(|k| k.execution_scope_kind()),
        Ok(ExecutionIdempotencyScopeKind::InnerFamilyCall)
    );
    assert_eq!(
        mutating_ok.map(|k| k.execution_scope_kind()),
        Ok(ExecutionIdempotencyScopeKind::StageExecution)
    );
} // validate_execution_context_enforces_scope_read_only_resume_and_fencing_token_rules
