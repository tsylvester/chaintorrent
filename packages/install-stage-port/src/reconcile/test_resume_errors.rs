//! Unit tests covering scripted `ResumeStageByKey` unexpected output variants, opaque store errors, non-monotonic reclaimed fencing tokens, and custody slot mismatches for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_idempotency_store_declaration,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParamsOverrides, PreCustodyMemberErrorParamsOverrides,
    SampleIdempotencyMemberError, build_post_custody_emitted_output_refusal_params,
    build_pre_custody_member_error_params, build_sample_idempotency_member_error,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageLeaseRenewedResponseOverrides, build_stage_lease_renewed_response,
};

use crate::acceptance::build_install_stage_input_forms;
use crate::declaration::InstallOperatingMode;

use super::dispatch::reconcile_install_stage;
use super::interface::{
    InstallStageEscalationReason, InstallStageReconcileEntryOutcome, InstallStageReconcileError,
    InstallStageReconcileTarget,
};
use super::mock::{
    EscalationNeededEntryOverrides, InstallStageReconcilePayloadOverrides,
    build_escalation_needed_entry, build_install_stage_reconcile_params,
    build_install_stage_reconcile_payload,
};
use super::test_harness::{
    INITIAL_TEST_UNIX_MILLIS, ScriptedInstallStagePort, ScriptedStorePort, expect_escalation,
    extract_onboarding_single_use_form, make_execution_key, make_onboarding_custody_slot,
    make_reconcile_deps, make_resume_reclaimed_response, make_store_deps, poll_ready,
};

/// Covers: XA-03@v3, SI-14@v3, SI-15@v3, IC-07@v3, BRANCH-RECONCILE-RESUME-STORE-ERROR-OR-UNEXPECTED-VARIANT@v3, BRANCH-RECONCILE-RESUME-NON-MONOTONIC-TOKEN@v3, BRANCH-RECONCILE-RESUME-CUSTODY-MISMATCH@v3
/// Contract: ResumeStageByKey fails closed on unexpected output variants, escalates opaque store errors preserving downcastable member source, and drops/escalates non-monotonic reclaimed tokens and mismatched custody slots without invoking IInstallStagePort.
/// Arrange: four scripted stores returning (1) unexpected StageLeaseRenewed variant, (2) opaque SampleIdempotencyMemberError, (3) ReclaimedInFlight with active_fencing_token == previous_lapsed_token, and (4) ReclaimedInFlight with empty custody slots despite FullNetworked OnboardingSecret plan.
/// Act: invoke reconcile_install_stage against each scripted store.
/// Assert: direct expect_stage_resumed_or_replay returns Err(UnexpectedStoreResponse), reconcile_install_stage emits exact single-entry EscalationNeeded vectors for (1) StoreProtocolError(EmittedOutputForm), (2) StoreProtocolError with downcastable SampleIdempotencyMemberError, (3) NonMonotonicFencingToken, and (4) CustodyFormMismatch, and stage port receives zero calls.
#[test]
fn resume_stage_handles_unexpected_variant_store_error_non_monotonic_token_and_custody_mismatch() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let key = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0x71_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let expected_form =
        SingleUseCustodySlotForm::RawWrapper(extract_onboarding_single_use_form(&input_forms));
    let payload = build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(INITIAL_TEST_UNIX_MILLIS),
                ..Default::default()
            },
        )),
        stage_input_forms: Some(input_forms.clone()),
        target: Some(InstallStageReconcileTarget::SingleKey {
            execution_key: key,
            expected_fingerprint: None,
        }),
    });
    let decl = build_idempotency_store_declaration(Default::default());
    let stage_port = ScriptedInstallStagePort::new(Vec::new());
    let member_err = build_sample_idempotency_member_error(Default::default());

    let wrong_output_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
        namespace: params.store_call_params.plan_params.namespace().clone(),
        scope_kind: key.into_stage_idempotency_key().scope_kind(),
        custodied_input_slots: vec![expected_form],
        expected_outcome_form: build_idempotency_outcome_record_form(Default::default()),
    };
    let direct_mismatch = super::validation::expect_stage_resumed_or_replay(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            StageLeaseRenewedResponseOverrides {
                output_form: Some(wrong_output_form.clone()),
                ..Default::default()
            },
        ))),
    );
    let wrong_var = ScriptedStorePort::new(vec![Ok(IdempotencyStoreOutput::StageLeaseRenewed(
        Box::new(build_stage_lease_renewed_response(
            StageLeaseRenewedResponseOverrides {
                output_form: Some(wrong_output_form),
                ..Default::default()
            },
        )),
    ))]);
    let store_err =
        ScriptedStorePort::new(vec![Err(IdempotencyStoreError::from_pre_custody_member(
            build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                source: Some(Box::new(member_err.clone())),
                ..Default::default()
            }),
        ))]);
    let non_mono = ScriptedStorePort::new(vec![Ok(make_resume_reclaimed_response(
        &params,
        key,
        FencingToken::initial(),
        FencingToken::initial(),
        INITIAL_TEST_UNIX_MILLIS,
        vec![expected_form],
        vec![make_onboarding_custody_slot(0x11_u8, &input_forms)],
    ))]);
    let token2 = FencingToken::initial().advance().expect("token 2");
    let bad_custody = ScriptedStorePort::new(vec![Ok(make_resume_reclaimed_response(
        &params,
        key,
        FencingToken::initial(),
        token2,
        INITIAL_TEST_UNIX_MILLIS,
        vec![expected_form],
        Vec::new(),
    ))]);

    // Act
    let r_wrong = poll_ready(reconcile_install_stage(
        &make_reconcile_deps(make_store_deps(decl.clone(), wrong_var), stage_port.clone()),
        params.clone(),
        payload.clone(),
    ));
    let r_err = poll_ready(reconcile_install_stage(
        &make_reconcile_deps(make_store_deps(decl.clone(), store_err), stage_port.clone()),
        params.clone(),
        payload.clone(),
    ))
    .expect("store error on resume must escalate");
    let r_mono = poll_ready(reconcile_install_stage(
        &make_reconcile_deps(make_store_deps(decl.clone(), non_mono), stage_port.clone()),
        params.clone(),
        payload.clone(),
    ))
    .expect("non-monotonic token must escalate");
    let r_cust = poll_ready(reconcile_install_stage(
        &make_reconcile_deps(make_store_deps(decl, bad_custody), stage_port.clone()),
        params,
        payload,
    ))
    .expect("custody mismatch must escalate");

    // Assert
    assert_eq!(
        direct_mismatch,
        Err(InstallStageReconcileError::UnexpectedStoreResponse {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    let r_wrong_outcome =
        r_wrong.expect("call_idempotency_store EmittedOutputForm refusal must escalate");
    let expected_wrong_resume_reason = InstallStageEscalationReason::StoreProtocolError {
        operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        source: Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                build_post_custody_emitted_output_refusal_params(
                    PostCustodyEmittedOutputRefusalParamsOverrides {
                        disposition: Some(
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                        ),
                        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                        ..Default::default()
                    },
                ),
            ),
        ),
    };
    assert_eq!(
        r_wrong_outcome.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(None),
                    reason: Some(expected_wrong_resume_reason),
                }
            ))
        )]
    );
    let expected_resume_store_reason = InstallStageEscalationReason::StoreProtocolError {
        operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        source: Box::new(IdempotencyStoreError::from_pre_custody_member(
            build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                source: Some(Box::new(member_err.clone())),
                ..Default::default()
            }),
        )),
    };
    assert_eq!(
        r_err.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(None),
                    reason: Some(expected_resume_store_reason),
                }
            ))
        )]
    );
    assert_eq!(
        expect_escalation(&r_err.entries[0])
            .reason
            .idempotency_store_error()
            .and_then(IdempotencyStoreError::downcast_member_source::<SampleIdempotencyMemberError>)
            .cloned(),
        Some(member_err)
    );
    assert_eq!(
        r_mono.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(Some(FencingToken::initial())),
                    reason: Some(InstallStageEscalationReason::NonMonotonicFencingToken {
                        previous_lapsed_token: FencingToken::initial(),
                        returned_token: FencingToken::initial(),
                    }),
                }
            ))
        )]
    );
    assert_eq!(
        r_cust.entries,
        vec![InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(build_escalation_needed_entry(
                EscalationNeededEntryOverrides {
                    stage_key: Some(key.into_stage_idempotency_key()),
                    reclaimed_fencing_token: Some(Some(token2)),
                    reason: Some(InstallStageEscalationReason::CustodyFormMismatch {
                        expected_slot_count: 1_usize,
                        actual_slot_count: 0_usize,
                        operating_mode: InstallOperatingMode::FullNetworked,
                    }),
                }
            ))
        )]
    );
    assert_eq!(stage_port.invocation_count(), 0_usize);
} // resume_stage_handles_unexpected_variant_store_error_non_monotonic_token_and_custody_mismatch
