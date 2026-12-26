//! Unit tests for member lookup, execution-scope parity, `Fresh` prechecks, `Fresh` dispatch success/error, single-use recovery, `ClaimStageCallDeps` formatting, and [`super::mock_call_claim_stage`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::{
    ClaimStageAcceptancePlanParams, ClaimStageAcceptancePlanParamsOverrides,
    ClaimStageAcceptanceReturn, ClaimStageCompositionRefusal, ClaimStageInputForms,
    build_claim_stage_acceptance_plan_params,
};
use crate::declaration::{
    ClaimStageIdentifier, ClaimStageInputSlot, ClaimStageMemberDeclaration, ClaimStageOperation,
    ClaimStagePlanParametersOverrides, build_claim_stage_plan_parameters,
};
use crate::error::{
    ClaimStageDisposition, ClaimStageError, ClaimStageFailedCapability,
    ClaimStagePreEffectDisposition, ClaimStagePreEffectMemberErrorParams,
    ClaimStagePreEffectRecoveryAction, ClaimStagePreEffectRefusalDetail,
    ClaimStagePreEffectRefusalParams, ClaimStageRecoveryAction, ClaimStageRefusalDetail,
    ClaimStageSlot, StubClaimStageMemberError, StubClaimStageMemberErrorParamsOverrides,
    build_stub_claim_stage_member_error,
};
use crate::port::{
    ClaimEscrowInputConstructorParamsOverrides, ClaimStageInput, ClaimStageInvocationEnvelope,
    ClaimStagePayloadConstructorParamsOverrides, build_add_sidecar_input, build_claim_escrow_input,
    build_claim_stage_escrow_hash_card_slot, build_claim_stage_payload,
    build_retire_parameter_set_input,
};

use super::call_claim_stage;
use super::dispatch::verify_declaration_member_match;
use super::interface::ClaimStageCallFn;
use super::mock::{
    ClaimStageCallDepsOverrides, ClaimStageCallParamsOverrides, build_claim_stage_call_deps,
    build_claim_stage_call_params, mock_call_claim_stage,
};
use super::test::{
    StubClaimStagePort, StubPortBehavior, call_params_for_operation, deps_with_stub, poll_ready,
    pq_publish_successor_input,
};

fn refuse_non_ml_dsa_87_anchor(
    _declaration: &ClaimStageMemberDeclaration,
    _plan_params: &ClaimStageAcceptancePlanParams,
    _input_forms: &ClaimStageInputForms,
) -> ClaimStageAcceptanceReturn {
    Err(ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor {
        actual_scheme: SignatureSchemeId::MlDsa65,
    })
}

/// Covers: PC-03@v3, X33@v3, BRANCH-CALL-DECLARATION-MEMBER-MISMATCH@v3
/// Contract: declaration-member mismatch check admits matching identifiers unchanged and refuses differing identifiers ahead of receipt acceptance and dispatch with ValueRefusal, StageDispatch, UnselectedIdentifier, and intact recovered single-use inputs.
/// Arrange: fresh ClaimEscrow payloads paired with matching identifiers and distinct identifiers against ClaimStageIdentifier::EscrowClaim.
/// Act: invoke verify_declaration_member_match on both matching and mismatching pairs.
/// Assert: matching identifiers return Ok(payload); mismatching identifiers return exact UnselectedIdentifier error with source() == None and constant-time-equal recovered ClaimEscrow inputs.
#[test]
fn call_refuses_declaration_member_mismatch_and_recovers_single_use_inputs() {
    // Arrange
    let matching_payload = build_claim_stage_payload(Default::default());
    let mismatch_payload = build_claim_stage_payload(Default::default());
    let expected_unconsumed =
        build_claim_stage_payload(Default::default()).into_unconsumed_inputs();
    let expected_error = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
            identifier: ClaimStageIdentifier::EscrowClaim,
        },
        unconsumed_inputs: build_claim_stage_payload(Default::default()).into_unconsumed_inputs(),
    });
    // Act
    let admitted = verify_declaration_member_match(
        ClaimStageIdentifier::EscrowClaim,
        ClaimStageIdentifier::EscrowClaim,
        ClaimStageIdentifier::EscrowClaim,
        matching_payload,
    );
    let refused = verify_declaration_member_match(
        1_u8,
        2_u8,
        ClaimStageIdentifier::EscrowClaim,
        mismatch_payload,
    );

    // Assert
    assert!(admitted.is_ok());
    let error = refused.expect_err("mismatched declaration member identifier must fail");
    assert_eq!(error, expected_error);
    assert_eq!(error.disposition(), ClaimStageDisposition::ValueRefusal);
    assert_eq!(
        error.failed_capability(),
        ClaimStageFailedCapability::StageDispatch
    );
    assert_eq!(
        error.refusal_detail(),
        Some(&ClaimStageRefusalDetail::UnselectedIdentifier {
            identifier: ClaimStageIdentifier::EscrowClaim,
        })
    );
    assert!(error.source().is_none());
    assert_eq!(error.into_unconsumed_inputs(), expected_unconsumed);
} // call_refuses_declaration_member_mismatch_and_recovers_single_use_inputs

/// Covers: PC-03@v3, X33@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: call_claim_stage refuses dispatch when params.identifier is absent from deps.members, recovering moved single-use inputs intact with zero port dispatch.
/// Arrange: ClaimStageCallDeps with an empty members map, default ClaimEscrow params, and a fresh ClaimEscrow payload.
/// Act: invoke call_claim_stage and poll to Ready.
/// Assert: returns whole-error UnselectedIdentifier (ValueRefusal, StageDispatch) with source() == None and intact constant-time-equal ClaimEscrow single-use inputs.
#[test]
fn call_refuses_unselected_identifier_and_recovers_single_use_inputs() {
    // Arrange
    let deps = build_claim_stage_call_deps(BTreeMap::new(), ClaimStageCallDepsOverrides::default());
    let params = build_claim_stage_call_params(Default::default());
    let payload = build_claim_stage_payload(Default::default());
    let expected_unconsumed =
        build_claim_stage_payload(Default::default()).into_unconsumed_inputs();
    let expected_error = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
            identifier: ClaimStageIdentifier::EscrowClaim,
        },
        unconsumed_inputs: build_claim_stage_payload(Default::default()).into_unconsumed_inputs(),
    });

    // Act
    let result = poll_ready(call_claim_stage(&deps, params, payload));

    // Assert
    let error = result.expect_err("unselected identifier must fail");
    assert_eq!(error, expected_error);
    assert!(error.source().is_none());
    assert_eq!(error.into_unconsumed_inputs(), expected_unconsumed);
} // call_refuses_unselected_identifier_and_recovers_single_use_inputs

/// Covers: PC-03@v3, X33@v3, BRANCH-CALL-EXECUTION-SCOPE-MISMATCH@v3
/// Contract: call_claim_stage refuses an idempotency key whose execution scope disagrees with plan_parameters.execution_scope ahead of acceptance and dispatch, returning KeyPayloadMismatch and intact moved single-use inputs.
/// Arrange: stub port wired under EscrowClaim, StageExecution plan params, and a fresh ClaimEscrow payload carrying an InnerFamilyCall idempotency key.
/// Act: invoke call_claim_stage and poll to Ready.
/// Assert: returns whole-error KeyPayloadMismatch (ValueRefusal, IdempotencyCustody), port invoke_count == 0, and recovered inputs equal submitted single-use inputs.
#[test]
fn call_refuses_execution_scope_mismatch_and_recovers_inputs() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let deps = deps_with_stub(&stub);
    let params = build_claim_stage_call_params(Default::default());
    let mismatched_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let payload = build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
        idempotency_key: Some(mismatched_key),
        ..Default::default()
    });
    let expected_unconsumed =
        build_claim_stage_payload(Default::default()).into_unconsumed_inputs();
    let expected_error = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch,
        unconsumed_inputs: build_claim_stage_payload(Default::default()).into_unconsumed_inputs(),
    });

    // Act
    let result = poll_ready(call_claim_stage(&deps, params, payload));

    // Assert
    let error = result.expect_err("execution scope mismatch must fail");
    assert_eq!(error, expected_error);
    assert_eq!(stub.invoke_count(), 0);
    assert_eq!(error.into_unconsumed_inputs(), expected_unconsumed);
} // call_refuses_execution_scope_mismatch_and_recovers_inputs

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, BRANCH-CALL-FRESH-OPERATION-MISMATCH@v3
/// Contract: call_claim_stage refuses a fresh payload targeting a different ClaimStageOperation than plan_parameters.operation ahead of acceptance and dispatch, returning ReceiptFormRefusal on Intent and recovering moved inputs.
/// Arrange: ClaimEscrow call params paired with a fresh AddSidecar payload.
/// Act: invoke call_claim_stage and poll to Ready.
/// Assert: returns whole-error ReceiptFormRefusal { ClaimEscrow, Input(Intent) }, port invoke_count == 0, and recovers SignedIntentOnly intact.
#[test]
fn call_refuses_fresh_operation_mismatch_and_recovers_inputs() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let deps = deps_with_stub(&stub);
    let params = build_claim_stage_call_params(Default::default());
    let payload = build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
        envelope: Some(ClaimStageInvocationEnvelope::Fresh(Box::new(
            ClaimStageInput::AddSidecar(Box::new(build_add_sidecar_input(Default::default()))),
        ))),
        ..Default::default()
    });
    let expected_unconsumed =
        ClaimStageInput::AddSidecar(Box::new(build_add_sidecar_input(Default::default())))
            .into_unconsumed_inputs();
    let expected_error = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::ClaimEscrow,
            expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent),
        },
        unconsumed_inputs: ClaimStageInput::AddSidecar(Box::new(build_add_sidecar_input(
            Default::default(),
        )))
        .into_unconsumed_inputs(),
    });

    // Act
    let result = poll_ready(call_claim_stage(&deps, params, payload));

    // Assert
    let error = result.expect_err("fresh operation mismatch must fail");
    assert_eq!(error, expected_error);
    assert_eq!(stub.invoke_count(), 0);
    assert_eq!(error.into_unconsumed_inputs(), expected_unconsumed);
} // call_refuses_fresh_operation_mismatch_and_recovers_inputs

/// Covers: PC-05@v3, PC-06@v3, CD-06@v3, LC-09@v3, BRANCH-CALL-FRESH-BATCH-OR-SIDECAR-COUNT-MISMATCH@v3
/// Contract: call_claim_stage enforces max_claim_set_records on ClaimEscrow and exact live_parameter_set_count on PublishSuccessor ahead of acceptance and dispatch, returning ReceiptFormRefusal on EscrowHashCard or SidecarBundle and intact recovered single-use inputs while admitting exact bounds.
/// Arrange: ClaimEscrow with 2 hash cards vs max_claim_set_records = 1 (plus exact-bound 1), and PublishSuccessor with 2 sidecar bundles vs live_parameter_set_count = 3 (plus exact-bound 2).
/// Act: invoke call_claim_stage across the two violating cases and two exact-bound cases.
/// Assert: both violating cases fail with exact ReceiptFormRefusal slots, zero port invocations, and constant-time-equal recovered inputs; both exact-bound cases succeed.
#[test]
fn call_refuses_fresh_batch_and_sidecar_count_bounds_and_recovers_inputs() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let deps = deps_with_stub(&stub);

    let claim_plan_max_one = build_claim_stage_call_params(ClaimStageCallParamsOverrides {
        acceptance_plan_params: Some(build_claim_stage_acceptance_plan_params(
            ClaimStageAcceptancePlanParamsOverrides {
                plan_parameters: Some(build_claim_stage_plan_parameters(
                    ClaimStagePlanParametersOverrides {
                        max_claim_set_records: Some(1_u32),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let two_card_claim = build_claim_escrow_input(ClaimEscrowInputConstructorParamsOverrides {
        escrow_hash_cards: Some(vec![
            build_claim_stage_escrow_hash_card_slot(Default::default()),
            build_claim_stage_escrow_hash_card_slot(Default::default()),
        ]),
        ..Default::default()
    });
    let claim_over_bound_payload =
        build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
            envelope: Some(ClaimStageInvocationEnvelope::Fresh(Box::new(
                ClaimStageInput::ClaimEscrow(Box::new(two_card_claim)),
            ))),
            ..Default::default()
        });
    let expected_claim_unconsumed =
        build_claim_stage_payload(Default::default()).into_unconsumed_inputs();
    let expected_claim_error =
        ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
            detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: ClaimStageOperation::ClaimEscrow,
                expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::EscrowHashCard),
            },
            unconsumed_inputs: build_claim_stage_payload(Default::default())
                .into_unconsumed_inputs(),
        });

    let mut successor_params_three =
        call_params_for_operation(ClaimStageOperation::PublishSuccessor);
    successor_params_three
        .acceptance_plan_params
        .plan_parameters = build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides {
        operation: Some(ClaimStageOperation::PublishSuccessor),
        finality_mode: Some(crate::declaration::ClaimStageFinalityMode::Resumable),
        sidecar_mutation_policy: Some(
            crate::declaration::SidecarMutationPolicy::FullLiveSetCoverage,
        ),
        parameter_set_lifecycle_action: Some(
            crate::declaration::ParameterSetLifecycleAction::PreserveLive,
        ),
        live_parameter_set_count: Some(3_u16),
        ..Default::default()
    });
    successor_params_three
        .acceptance_plan_params
        .declared_sidecar_count = Some(3_u16);
    let successor_payload_two =
        build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
            envelope: Some(ClaimStageInvocationEnvelope::Fresh(Box::new(
                ClaimStageInput::PublishSuccessor(Box::new(pq_publish_successor_input())),
            ))),
            ..Default::default()
        });
    let expected_successor_unconsumed =
        ClaimStageInput::PublishSuccessor(Box::new(pq_publish_successor_input()))
            .into_unconsumed_inputs();
    let expected_successor_error =
        ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
            detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: ClaimStageOperation::PublishSuccessor,
                expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::SidecarBundle),
            },
            unconsumed_inputs: ClaimStageInput::PublishSuccessor(Box::new(
                pq_publish_successor_input(),
            ))
            .into_unconsumed_inputs(),
        });

    // Act
    let claim_over = poll_ready(call_claim_stage(
        &deps,
        claim_plan_max_one.clone(),
        claim_over_bound_payload,
    ));
    let successor_mismatch = poll_ready(call_claim_stage(
        &deps,
        successor_params_three,
        successor_payload_two,
    ));
    let count_after_refusals = stub.invoke_count();
    let claim_at_bound = poll_ready(call_claim_stage(
        &deps,
        claim_plan_max_one,
        build_claim_stage_payload(Default::default()),
    ));
    let successor_at_bound = poll_ready(call_claim_stage(
        &deps,
        call_params_for_operation(ClaimStageOperation::PublishSuccessor),
        build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
            envelope: Some(ClaimStageInvocationEnvelope::Fresh(Box::new(
                ClaimStageInput::PublishSuccessor(Box::new(pq_publish_successor_input())),
            ))),
            ..Default::default()
        }),
    ));

    // Assert
    let claim_err = claim_over.expect_err("claim batch over max_claim_set_records must fail");
    assert_eq!(claim_err, expected_claim_error);
    assert_eq!(
        claim_err.into_unconsumed_inputs(),
        expected_claim_unconsumed
    );
    let succ_err = successor_mismatch.expect_err("successor sidecar count mismatch must fail");
    assert_eq!(succ_err, expected_successor_error);
    assert_eq!(
        succ_err.into_unconsumed_inputs(),
        expected_successor_unconsumed
    );
    assert_eq!(count_after_refusals, 0);
    assert_eq!(
        claim_at_bound
            .expect("exact max_claim_set_records bound passes")
            .operation(),
        ClaimStageOperation::ClaimEscrow
    );
    assert_eq!(
        successor_at_bound
            .expect("exact live_parameter_set_count bound passes")
            .operation(),
        ClaimStageOperation::PublishSuccessor
    );
    assert_eq!(stub.invoke_count(), 2);
} // call_refuses_fresh_batch_and_sidecar_count_bounds_and_recovers_inputs

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-CALL-FRESH-RECEIPT-ACCEPTANCE-REFUSED@v3
/// Contract: call_claim_stage maps any Err from deps.admit_composition through slot_for_composition_refusal into ReceiptFormRefusal ahead of dispatch and returns all moved single-use inputs intact.
/// Arrange: ClaimStageCallDeps wired with an admit_composition returning NonMlDsa87ClaimantAnchor and a fresh ClaimEscrow payload.
/// Act: invoke call_claim_stage and poll to Ready.
/// Assert: returns whole-error ReceiptFormRefusal { ClaimEscrow, Input(ClaimantPqAnchor) }, zero port invocations, and constant-time-equal recovered ClaimEscrow inputs.
#[test]
fn call_refuses_fresh_receipt_acceptance_failure_and_recovers_inputs() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let cloned: std::sync::Arc<StubClaimStagePort> = std::sync::Arc::clone(&stub);
    let port: std::sync::Arc<dyn crate::port::IClaimStagePort> = cloned;
    let deps = build_claim_stage_call_deps(
        BTreeMap::from([(ClaimStageIdentifier::EscrowClaim, port)]),
        ClaimStageCallDepsOverrides {
            admit_composition: Some(refuse_non_ml_dsa_87_anchor),
        },
    );
    let params = build_claim_stage_call_params(Default::default());
    let payload = build_claim_stage_payload(Default::default());
    let expected_unconsumed =
        build_claim_stage_payload(Default::default()).into_unconsumed_inputs();
    let expected_error = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: ClaimStageOperation::ClaimEscrow,
            expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::ClaimantPqAnchor),
        },
        unconsumed_inputs: build_claim_stage_payload(Default::default()).into_unconsumed_inputs(),
    });

    // Act
    let result = poll_ready(call_claim_stage(&deps, params, payload));

    // Assert
    let error = result.expect_err("refused receipt acceptance must fail");
    assert_eq!(error, expected_error);
    assert_eq!(stub.invoke_count(), 0);
    assert_eq!(error.into_unconsumed_inputs(), expected_unconsumed);
} // call_refuses_fresh_receipt_acceptance_failure_and_recovers_inputs

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v3
/// Contract: call_claim_stage dispatches accepted Fresh calls to the selected IClaimStagePort and returns Ok(ClaimStageOutput) directly, while mock_call_claim_stage satisfies ClaimStageCallFn across all five operations.
/// Arrange: stub port wired under EscrowClaim with real admit_claim_stage_composition, fresh ClaimEscrow and RetireParameterSet payloads, and ClaimStageCallFn pointer bound to mock_call_claim_stage.
/// Act: execute call_claim_stage on ClaimEscrow and RetireParameterSet and invoke mock_call_claim_stage for every ClaimStageOperation.
/// Assert: every call returns Ok with exact matching ClaimStageOperation, stub invoke_count == 2, and ClaimStageCallDeps Debug omits concrete types while naming EscrowClaim and "<admit_claim_stage_composition>".
#[test]
fn call_fresh_dispatch_succeeds_and_mock_matches_call_fn_signature() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let deps = deps_with_stub(&stub);
    let claim_params = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    let claim_payload = build_claim_stage_payload(Default::default());
    let retire_params = call_params_for_operation(ClaimStageOperation::RetireParameterSet);
    let retire_payload = build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
        envelope: Some(ClaimStageInvocationEnvelope::Fresh(Box::new(
            ClaimStageInput::RetireParameterSet(Box::new(build_retire_parameter_set_input(
                Default::default(),
            ))),
        ))),
        ..Default::default()
    });
    let call_fn: ClaimStageCallFn = mock_call_claim_stage;
    let deps_debug = format!("{deps:?}");

    // Act
    let claim_out = poll_ready(call_claim_stage(&deps, claim_params, claim_payload));
    let retire_out = poll_ready(call_claim_stage(&deps, retire_params, retire_payload));
    let mut mock_ops = Vec::new();
    for operation in ClaimStageOperation::ALL {
        let out = poll_ready(call_fn(
            &deps,
            call_params_for_operation(operation),
            build_claim_stage_payload(Default::default()),
        ))
        .expect("mock_call_claim_stage returns Ok");
        mock_ops.push(out.operation());
    }

    // Assert
    assert_eq!(
        claim_out.expect("fresh ClaimEscrow succeeds").operation(),
        ClaimStageOperation::ClaimEscrow
    );
    assert_eq!(
        retire_out
            .expect("fresh RetireParameterSet succeeds")
            .operation(),
        ClaimStageOperation::RetireParameterSet
    );
    assert_eq!(stub.invoke_count(), 2);
    assert_eq!(mock_ops.as_slice(), &ClaimStageOperation::ALL);
    assert!(deps_debug.contains("EscrowClaim"));
    assert!(deps_debug.contains("<admit_claim_stage_composition>"));
    assert!(!deps_debug.contains("StubClaimStagePort"));
} // call_fresh_dispatch_succeeds_and_mock_matches_call_fn_signature

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-CALL-FRESH-DISPATCH-ERROR@v3
/// Contract: call_claim_stage propagates member errors from Fresh IClaimStagePort::invoke unchanged, preserving opaque member-source downcasting and moved unconsumed single-use inputs.
/// Arrange: stub port configured with PreEffectMemberFailure returning StubClaimStageMemberError("member_pre_effect_failure", 401) and moved ClaimEscrow inputs.
/// Act: invoke call_claim_stage with an accepted Fresh ClaimEscrow payload.
/// Assert: returned ClaimStageError matches whole outer error, downcasts to exact StubClaimStageMemberError, and recovers constant-time-equal single-use inputs.
#[test]
fn call_fresh_dispatch_propagates_member_error_with_opaque_source_and_recovery() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::PreEffectMemberFailure);
    let deps = deps_with_stub(&stub);
    let params = build_claim_stage_call_params(Default::default());
    let payload = build_claim_stage_payload(Default::default());
    let expected_unconsumed =
        build_claim_stage_payload(Default::default()).into_unconsumed_inputs();
    let expected_source =
        build_stub_claim_stage_member_error(StubClaimStageMemberErrorParamsOverrides {
            label: Some("member_pre_effect_failure".to_owned()),
            detail_code: Some(401_u16),
        });
    let expected_error =
        ClaimStageError::from_pre_effect_member_source(ClaimStagePreEffectMemberErrorParams {
            disposition: ClaimStagePreEffectDisposition::PreEffectFailure,
            failed_capability: ClaimStageFailedCapability::ClaimVoucherVerification,
            recovery_action: ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher,
            member_source: Box::new(expected_source.clone()),
            unconsumed_inputs: build_claim_stage_payload(Default::default())
                .into_unconsumed_inputs(),
        });

    // Act
    let result = poll_ready(call_claim_stage(&deps, params, payload));

    // Assert
    let error = result.expect_err("member failure must propagate");
    assert_eq!(stub.invoke_count(), 1);
    assert_eq!(error, expected_error);
    assert_eq!(error.disposition(), ClaimStageDisposition::PreEffectFailure);
    assert_eq!(
        error.recovery_action(),
        ClaimStageRecoveryAction::RequestFreshClaimVoucher
    );
    assert_eq!(
        error.downcast_member_source_ref::<StubClaimStageMemberError>(),
        Some(&expected_source)
    );
    assert_eq!(error.into_unconsumed_inputs(), expected_unconsumed);
} // call_fresh_dispatch_propagates_member_error_with_opaque_source_and_recovery
