//! Unit tests for `ResumeByKey` plan-parity refusals, `ResumeByKey` dispatch success, and `ResumeByKey` settled/ambiguous/opaque error propagation in [`super::call_claim_stage`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_observed_settlement_outcome,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::acceptance::ClaimStageFinalityOrderingContextOverrides;
use crate::declaration::{
    ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageInnerCapability,
    ClaimStageInputSlot, ClaimStageMemberDeclarationOverrides, ClaimStageOperation,
    ClaimStageOutputSlot, ClaimStagePlanParametersOverrides, IssuanceHandoverPolicy,
    ParameterSetLifecycleAction, SidecarMutationPolicy, build_claim_stage_member_declaration,
    build_claim_stage_plan_parameters,
};
use crate::error::{
    ClaimStageError, ClaimStageFailedCapability, ClaimStagePostEffectMemberErrorParams,
    ClaimStagePostEffectMemberOutcome, ClaimStagePreEffectRefusalDetail,
    ClaimStagePreEffectRefusalParams, ClaimStageSettledOrInFlightRefusalDetail,
    ClaimStageSettledOrInFlightRefusalParams, ClaimStageSettledRecoveryAction, ClaimStageSlot,
    ClaimStageUnconsumedInputs, StubClaimStageMemberError,
    StubClaimStageMemberErrorParamsOverrides, build_stub_claim_stage_member_error,
};
use crate::port::{
    ClaimStageInvocationEnvelope, ClaimStagePayloadConstructorParamsOverrides,
    build_claim_stage_payload,
};

use super::call_claim_stage;
use super::interface::ClaimStageCallParams;
use super::test::{
    StubClaimStagePort, StubPortBehavior, call_params_for_operation, deps_with_stub, poll_ready,
};

fn resume_payload(scope: ExecutionIdempotencyScopeKind) -> crate::port::ClaimStagePayload {
    build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope),
                ..Default::default()
            },
        )),
        envelope: Some(ClaimStageInvocationEnvelope::ResumeByKey),
    })
}

fn expected_resume_receipt_refusal(
    operation: ClaimStageOperation,
    slot: ClaimStageInputSlot,
) -> ClaimStageError {
    ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation,
            expected_slot: ClaimStageSlot::Input(slot),
        },
        unconsumed_inputs: ClaimStageUnconsumedInputs::None,
    })
}

fn build_plan_parity_violation_cases() -> Vec<(
    ClaimStageCallParams,
    ClaimStageOperation,
    ClaimStageInputSlot,
)> {
    let mut op_mismatch = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    op_mismatch.member_declaration =
        call_params_for_operation(ClaimStageOperation::RetireParameterSet).member_declaration;

    let mut finality_not_admitted = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    finality_not_admitted.acceptance_plan_params.plan_parameters =
        build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides {
            finality_mode: Some(ClaimStageFinalityMode::Terminal),
            ..Default::default()
        });

    let mut crash_not_admitted = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    crash_not_admitted.member_declaration =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            admitted_crash_repetition_policies: Some(BTreeSet::from([
                ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
            ])),
            ..Default::default()
        });
    crash_not_admitted.acceptance_plan_params.plan_parameters =
        build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides {
            crash_repetition_policy: Some(
                ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
            ),
            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        });

    let mut non_compensable_before_refusal =
        call_params_for_operation(ClaimStageOperation::AddSidecar);
    non_compensable_before_refusal
        .acceptance_plan_params
        .finality_ordering
        .has_downstream_or_concurrent_refusal_capable_stage = true;

    let mut refusal_after_non_compensable =
        call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    refusal_after_non_compensable
        .acceptance_plan_params
        .finality_ordering
        .has_non_compensable_upstream_or_concurrent_irreversible_stage = true;

    let mut compensable_missing_wiring =
        call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    compensable_missing_wiring
        .acceptance_plan_params
        .finality_ordering
        .compensation_wired_in_plan = false;

    let mut unexpected_saga_wiring =
        call_params_for_operation(ClaimStageOperation::RetireParameterSet);
    unexpected_saga_wiring
        .acceptance_plan_params
        .finality_ordering
        .finalizer_wired_in_plan = true;

    let mut collaborator_mismatch = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    collaborator_mismatch
        .acceptance_plan_params
        .wired_inner_capabilities
        .remove(&ClaimStageInnerCapability::ChainLedger);

    let mut missing_required_cap = call_params_for_operation(ClaimStageOperation::AddSidecar);
    let mut reduced_caps = missing_required_cap
        .member_declaration
        .inner_capabilities()
        .clone();
    reduced_caps.remove(&ClaimStageInnerCapability::SidecarGate);
    missing_required_cap.member_declaration =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            operation: Some(ClaimStageOperation::AddSidecar),
            accepted_input_forms: Some(
                missing_required_cap
                    .member_declaration
                    .accepted_input_forms()
                    .clone(),
            ),
            emitted_output_forms: Some(
                missing_required_cap
                    .member_declaration
                    .emitted_output_forms()
                    .clone(),
            ),
            output_inheritances: Some(
                missing_required_cap
                    .member_declaration
                    .output_inheritances()
                    .clone(),
            ),
            required_relations: Some(
                missing_required_cap
                    .member_declaration
                    .required_relations()
                    .clone(),
            ),
            inner_capabilities: Some(reduced_caps.clone()),
            admitted_finality_modes: Some(
                missing_required_cap
                    .member_declaration
                    .admitted_finality_modes()
                    .clone(),
            ),
            admitted_crash_repetition_policies: Some(
                missing_required_cap
                    .member_declaration
                    .admitted_crash_repetition_policies()
                    .clone(),
            ),
            can_raise_post_admission_refusal: Some(
                missing_required_cap
                    .member_declaration
                    .can_raise_post_admission_refusal(),
            ),
            refusal_can_follow_own_effect: Some(
                missing_required_cap
                    .member_declaration
                    .refusal_can_follow_own_effect(),
            ),
            ..Default::default()
        });
    missing_required_cap
        .acceptance_plan_params
        .wired_inner_capabilities = reduced_caps;

    let mut missing_handover = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    let mut accepted_no_handover = missing_handover
        .member_declaration
        .accepted_input_forms()
        .clone();
    accepted_no_handover.remove(&ClaimStageInputSlot::HandoverSecret);
    accepted_no_handover.remove(&ClaimStageInputSlot::HandoverProof);
    let mut emitted_no_handover = missing_handover
        .member_declaration
        .emitted_output_forms()
        .clone();
    emitted_no_handover.remove(&ClaimStageOutputSlot::HandoverAcceptance);
    let mut inheritances_no_handover = missing_handover
        .member_declaration
        .output_inheritances()
        .clone();
    inheritances_no_handover
        .retain(|item| item.output_slot != ClaimStageOutputSlot::HandoverAcceptance);
    missing_handover.member_declaration =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            accepted_input_forms: Some(accepted_no_handover),
            emitted_output_forms: Some(emitted_no_handover),
            output_inheritances: Some(inheritances_no_handover),
            ..Default::default()
        });
    missing_handover.acceptance_plan_params.plan_parameters =
        build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides {
            issuance_handover_policy: Some(IssuanceHandoverPolicy::EncryptedWithCompatibilityProof),
            ..Default::default()
        });

    let mut release_disallows_eip155 = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    release_disallows_eip155
        .acceptance_plan_params
        .plan_parameters = build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides {
        caip2_namespace: Some(Caip2ChainNamespace::Eip155),
        ..Default::default()
    });
    release_disallows_eip155.acceptance_plan_params.release_form =
        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly;

    let mut missing_successor_count =
        call_params_for_operation(ClaimStageOperation::PublishSuccessor);
    missing_successor_count
        .acceptance_plan_params
        .declared_sidecar_count = None;

    let mut wrong_successor_count =
        call_params_for_operation(ClaimStageOperation::PublishSuccessor);
    wrong_successor_count
        .acceptance_plan_params
        .declared_sidecar_count = Some(4_u16);

    let mut extraneous_sidecar_count =
        call_params_for_operation(ClaimStageOperation::RetireParameterSet);
    extraneous_sidecar_count
        .acceptance_plan_params
        .declared_sidecar_count = Some(2_u16);

    vec![
        (
            op_mismatch,
            ClaimStageOperation::ClaimEscrow,
            ClaimStageInputSlot::Intent,
        ),
        (
            finality_not_admitted,
            ClaimStageOperation::ClaimEscrow,
            ClaimStageInputSlot::Intent,
        ),
        (
            crash_not_admitted,
            ClaimStageOperation::ClaimEscrow,
            ClaimStageInputSlot::Intent,
        ),
        (
            non_compensable_before_refusal,
            ClaimStageOperation::AddSidecar,
            ClaimStageInputSlot::Intent,
        ),
        (
            refusal_after_non_compensable,
            ClaimStageOperation::ClaimEscrow,
            ClaimStageInputSlot::Intent,
        ),
        (
            compensable_missing_wiring,
            ClaimStageOperation::ClaimEscrow,
            ClaimStageInputSlot::Intent,
        ),
        (
            unexpected_saga_wiring,
            ClaimStageOperation::RetireParameterSet,
            ClaimStageInputSlot::Intent,
        ),
        (
            collaborator_mismatch,
            ClaimStageOperation::ClaimEscrow,
            ClaimStageInputSlot::Intent,
        ),
        (
            missing_required_cap,
            ClaimStageOperation::AddSidecar,
            ClaimStageInputSlot::Intent,
        ),
        (
            missing_handover,
            ClaimStageOperation::ClaimEscrow,
            ClaimStageInputSlot::HandoverSecret,
        ),
        (
            release_disallows_eip155,
            ClaimStageOperation::ClaimEscrow,
            ClaimStageInputSlot::Intent,
        ),
        (
            missing_successor_count,
            ClaimStageOperation::PublishSuccessor,
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            wrong_successor_count,
            ClaimStageOperation::PublishSuccessor,
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            extraneous_sidecar_count,
            ClaimStageOperation::RetireParameterSet,
            ClaimStageInputSlot::SidecarBundle,
        ),
    ]
}

/// Covers: PC-03@v3, PC-05@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-CALL-RESUME-PLAN-PARITY-REFUSED@v3
/// Contract: call_claim_stage refuses every ResumeByKey plan-to-declaration parity violation fail-closed ahead of IClaimStagePort::invoke with exact ReceiptFormRefusal expected_slot (Intent, HandoverSecret, or SidecarBundle) and ClaimStageUnconsumedInputs::None.
/// Arrange: fourteen ResumeByKey call parameter fixtures isolating every plan, finality, collaborator, mandatory capability, handover, release-namespace, and sidecar-count parity violation.
/// Act: invoke call_claim_stage on each fixture with a matching-scope ResumeByKey payload.
/// Assert: every call fails with exact expected whole ReceiptFormRefusal error, ClaimStageUnconsumedInputs::None, source() == None, and zero port invocations.
#[test]
fn call_resume_refuses_all_plan_parity_violations_with_exact_slots() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let deps = deps_with_stub(&stub);
    let cases = build_plan_parity_violation_cases();

    // Act & Assert
    for (params, expected_op, expected_slot) in cases {
        let scope = params
            .acceptance_plan_params
            .plan_parameters
            .execution_scope();
        let result = poll_ready(call_claim_stage(&deps, params, resume_payload(scope)));
        let error = result.expect_err("resume plan parity violation must fail");
        assert_eq!(
            error,
            expected_resume_receipt_refusal(expected_op, expected_slot)
        );
        assert!(error.source().is_none());
        assert_eq!(
            error.into_unconsumed_inputs(),
            ClaimStageUnconsumedInputs::None
        );
    }
    assert_eq!(stub.invoke_count(), 0);
} // call_resume_refuses_all_plan_parity_violations_with_exact_slots

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-CALL-RESUME-DISPATCH-SUCCESS@v3
/// Contract: call_claim_stage dispatches ResumeByKey calls passing plan parity to IClaimStagePort::invoke and returns Ok(ClaimStageOutput) directly across StageExecution and SagaFinalizer scopes.
/// Arrange: valid StageExecution ResumeByKey params for ReplaceCredential and valid SagaFinalizer ResumeByKey params for Compensable ClaimEscrow wired to a succeeding stub port.
/// Act: invoke call_claim_stage on both ResumeByKey calls.
/// Assert: both calls return Ok with exact expected ClaimStageOperation and stub invoke_count == 2.
#[test]
fn call_resume_dispatch_succeeds_for_stage_and_saga_keys() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let deps = deps_with_stub(&stub);
    let replace_params = call_params_for_operation(ClaimStageOperation::ReplaceCredential);
    let mut finalizer_params = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    finalizer_params.acceptance_plan_params.plan_parameters =
        build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides {
            operation: Some(ClaimStageOperation::ClaimEscrow),
            finality_mode: Some(ClaimStageFinalityMode::Compensable),
            crash_repetition_policy: Some(
                ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
            ),
            sidecar_mutation_policy: Some(SidecarMutationPolicy::Unchanged),
            parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::RegisterAndMarkLive),
            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        });
    finalizer_params.acceptance_plan_params.finality_ordering =
        crate::acceptance::build_claim_stage_finality_ordering_context(
            ClaimStageFinalityOrderingContextOverrides {
                finalizer_wired_in_plan: Some(true),
                compensation_wired_in_plan: Some(true),
                ..Default::default()
            },
        );

    // Act
    let replace_res = poll_ready(call_claim_stage(
        &deps,
        replace_params,
        resume_payload(ExecutionIdempotencyScopeKind::StageExecution),
    ));
    let finalizer_res = poll_ready(call_claim_stage(
        &deps,
        finalizer_params,
        resume_payload(ExecutionIdempotencyScopeKind::SagaFinalizer),
    ));

    // Assert
    assert_eq!(
        replace_res
            .expect("StageExecution ResumeByKey succeeds")
            .operation(),
        ClaimStageOperation::ReplaceCredential
    );
    assert_eq!(
        finalizer_res
            .expect("SagaFinalizer ResumeByKey succeeds")
            .operation(),
        ClaimStageOperation::ClaimEscrow
    );
    assert_eq!(stub.invoke_count(), 2);
} // call_resume_dispatch_succeeds_for_stage_and_saga_keys

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-CALL-RESUME-DISPATCH-ERROR@v3
/// Contract: call_claim_stage propagates ResumeByKey member errors (ReplayedFailure, AlreadyClaimedSingleUseOutput, LiveLeaseConflict, and opaque post-effect member source) unchanged.
/// Arrange: four stub ports returning ReplayedFailure, AlreadyClaimedSingleUseOutput, LiveLeaseConflictInFlight, and PostEffectMemberError(StubClaimStageMemberError).
/// Act: invoke call_claim_stage with valid ResumeByKey payloads across all four stubs.
/// Assert: each error equals the exact expected whole ClaimStageError, carries ClaimStageUnconsumedInputs::None, and the opaque member error downcasts to exact StubClaimStageMemberError.
#[test]
fn call_resume_dispatch_propagates_settled_ambiguous_and_opaque_errors() {
    // Arrange
    let replayed_stub = StubClaimStagePort::new(StubPortBehavior::SettledReplayedFailure);
    let claimed_stub = StubClaimStagePort::new(StubPortBehavior::SettledAlreadyClaimed);
    let conflict_stub = StubClaimStagePort::new(StubPortBehavior::AmbiguousLiveLeaseConflict);
    let opaque_stub = StubClaimStagePort::new(StubPortBehavior::PostEffectMemberError);
    let expected_opaque_source =
        build_stub_claim_stage_member_error(StubClaimStageMemberErrorParamsOverrides {
            label: Some("member_settled_post_effect".to_owned()),
            detail_code: Some(501_u16),
        });

    // Act
    let replayed_err = poll_ready(call_claim_stage(
        &deps_with_stub(&replayed_stub),
        call_params_for_operation(ClaimStageOperation::ClaimEscrow),
        resume_payload(ExecutionIdempotencyScopeKind::StageExecution),
    ))
    .expect_err("ReplayedFailure propagates");
    let claimed_err = poll_ready(call_claim_stage(
        &deps_with_stub(&claimed_stub),
        call_params_for_operation(ClaimStageOperation::ClaimEscrow),
        resume_payload(ExecutionIdempotencyScopeKind::StageExecution),
    ))
    .expect_err("AlreadyClaimedSingleUseOutput propagates");
    let conflict_err = poll_ready(call_claim_stage(
        &deps_with_stub(&conflict_stub),
        call_params_for_operation(ClaimStageOperation::ClaimEscrow),
        resume_payload(ExecutionIdempotencyScopeKind::StageExecution),
    ))
    .expect_err("LiveLeaseConflict propagates");
    let opaque_err = poll_ready(call_claim_stage(
        &deps_with_stub(&opaque_stub),
        call_params_for_operation(ClaimStageOperation::ClaimEscrow),
        resume_payload(ExecutionIdempotencyScopeKind::StageExecution),
    ))
    .expect_err("PostEffectMemberError propagates");

    // Assert
    assert_eq!(
        replayed_err,
        ClaimStageError::settled_or_in_flight_refusal(ClaimStageSettledOrInFlightRefusalParams {
            detail: ClaimStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            },
            failed_capability: ClaimStageFailedCapability::EscrowClaimSettlement,
        })
    );
    assert_eq!(
        replayed_err.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );
    assert_eq!(
        claimed_err,
        ClaimStageError::settled_or_in_flight_refusal(ClaimStageSettledOrInFlightRefusalParams {
            detail: ClaimStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
            failed_capability: ClaimStageFailedCapability::EscrowClaimSettlement,
        })
    );
    assert_eq!(
        claimed_err.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );
    assert_eq!(
        conflict_err,
        ClaimStageError::settled_or_in_flight_refusal(ClaimStageSettledOrInFlightRefusalParams {
            detail: ClaimStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
            failed_capability: ClaimStageFailedCapability::IdempotencyCustody,
        })
    );
    assert_eq!(
        conflict_err.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );
    assert_eq!(
        opaque_err,
        ClaimStageError::from_post_effect_member_source(ClaimStagePostEffectMemberErrorParams {
            outcome: ClaimStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action: ClaimStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
            },
            failed_capability: ClaimStageFailedCapability::EscrowClaimSettlement,
            member_source: Box::new(expected_opaque_source.clone()),
        })
    );
    assert_eq!(
        opaque_err.downcast_member_source_ref::<StubClaimStageMemberError>(),
        Some(&expected_opaque_source)
    );
    assert_eq!(
        opaque_err.into_unconsumed_inputs(),
        ClaimStageUnconsumedInputs::None
    );
} // call_resume_dispatch_propagates_settled_ambiguous_and_opaque_errors
