//! Unit tests for move-only [`ClaimStageInput`], [`ClaimStageInvocationEnvelope`], and [`ClaimStagePayload`] in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_claim_voucher_product, build_signed_intent_product,
};

use crate::declaration::ClaimStageOperation;
use crate::error::{
    ClaimEscrowUnconsumedInputsOverrides, ClaimStageError, ClaimStagePreEffectRefusalDetail,
    ClaimStagePreEffectRefusalParams, ClaimStageUnconsumedInputs,
    build_claim_escrow_unconsumed_inputs,
};

use super::interface::{
    ClaimStageInput, ClaimStageInvocationEnvelope, ClaimStagePayload,
    ClaimStagePayloadConstructorParams,
};
use super::mock::{
    ClaimStagePayloadConstructorParamsOverrides, build_add_sidecar_input, build_claim_escrow_input,
    build_claim_stage_payload_constructor_params, build_publish_successor_input,
    build_replace_credential_input, build_retire_parameter_set_input,
};

fn assert_key_payload_mismatch(
    case_name: &str,
    actual: ClaimStageError,
    expected_for_outer: ClaimStageUnconsumedInputs,
    expected_for_extract: ClaimStageUnconsumedInputs,
) {
    let expected = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch,
        unconsumed_inputs: expected_for_outer,
    });
    assert_eq!(actual, expected, "case `{case_name}` outer error mismatch");
    assert!(
        actual.source().is_none(),
        "case `{case_name}` expected source() == None"
    );
    assert_eq!(
        actual.into_unconsumed_inputs(),
        expected_for_extract,
        "case `{case_name}` extracted unconsumed inputs mismatch"
    );
}

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-PAYLOAD-FINALIZER-OR-COMPENSATION-FRESH-REFUSED, BRANCH-PAYLOAD-VALID-AND-PROJECTIONS
/// Contract: ClaimStagePayload::try_new refuses Fresh envelopes on SagaFinalizer and SagaCompensation keys with KeyPayloadMismatch recovering moved single-use inputs, admits Fresh on StageExecution/InnerFamilyCall and ResumeByKey on all scopes, and projects operation/input_slot_forms/secret-free Display/Debug across all five ClaimStageInput arms.
/// Arrange: SagaFinalizer and SagaCompensation keys paired with Fresh inputs, StageExecution/InnerFamilyCall keys with Fresh inputs across all five operations, and ResumeByKey across all four scopes.
/// Act: construct ClaimStagePayload instances via try_new, inspect projections and diagnostics, and test into_parts and into_unconsumed_inputs.
/// Assert: finalizer/compensation Fresh attempts match whole expected ClaimStageError with source() == None and exact recovered single-use inputs; ResumeByKey across all four scopes yields None operation/slot forms and empty unconsumed inputs; valid Fresh payloads expose exact operation, slot counts, into_parts, non-empty unconsumed inputs, and secret-free Display/Debug.
#[test]
fn payload_enforces_saga_resume_only_and_projects_all_five_input_arms() {
    // Arrange
    let finalizer_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let compensation_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
            ..Default::default()
        },
    );
    let inner_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let all_resume_keys = [
        (
            ExecutionIdempotencyScopeKind::StageExecution,
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                    ..Default::default()
                },
            ),
        ),
        (ExecutionIdempotencyScopeKind::InnerFamilyCall, inner_key),
        (ExecutionIdempotencyScopeKind::SagaFinalizer, finalizer_key),
        (
            ExecutionIdempotencyScopeKind::SagaCompensation,
            compensation_key,
        ),
    ];

    // Act
    let finalizer_err = ClaimStagePayload::try_new(ClaimStagePayloadConstructorParams {
        idempotency_key: finalizer_key,
        envelope: ClaimStageInvocationEnvelope::Fresh(Box::new(ClaimStageInput::ClaimEscrow(
            Box::new(build_claim_escrow_input(Default::default())),
        ))),
    })
    .unwrap_err();
    let compensation_err = ClaimStagePayload::try_new(ClaimStagePayloadConstructorParams {
        idempotency_key: compensation_key,
        envelope: ClaimStageInvocationEnvelope::Fresh(Box::new(ClaimStageInput::AddSidecar(
            Box::new(build_add_sidecar_input(Default::default())),
        ))),
    })
    .unwrap_err();
    let resume_payloads = all_resume_keys.map(|(scope, idempotency_key)| {
        (
            scope,
            ClaimStagePayload::try_new(ClaimStagePayloadConstructorParams {
                idempotency_key,
                envelope: ClaimStageInvocationEnvelope::ResumeByKey,
            })
            .expect("ResumeByKey valid for every execution scope"),
        )
    });
    let inner_fresh_payload = ClaimStagePayload::try_new(ClaimStagePayloadConstructorParams {
        idempotency_key: inner_key,
        envelope: ClaimStageInvocationEnvelope::Fresh(Box::new(ClaimStageInput::PublishSuccessor(
            Box::new(build_publish_successor_input(Default::default())),
        ))),
    })
    .expect("inner Fresh valid");

    let all_five_inputs = [
        (
            ClaimStageInput::ClaimEscrow(Box::new(build_claim_escrow_input(Default::default()))),
            ClaimStageOperation::ClaimEscrow,
            6_usize,
        ),
        (
            ClaimStageInput::AddSidecar(Box::new(build_add_sidecar_input(Default::default()))),
            ClaimStageOperation::AddSidecar,
            3_usize,
        ),
        (
            ClaimStageInput::PublishSuccessor(Box::new(build_publish_successor_input(
                Default::default(),
            ))),
            ClaimStageOperation::PublishSuccessor,
            4_usize,
        ),
        (
            ClaimStageInput::ReplaceCredential(Box::new(build_replace_credential_input(
                Default::default(),
            ))),
            ClaimStageOperation::ReplaceCredential,
            4_usize,
        ),
        (
            ClaimStageInput::RetireParameterSet(Box::new(build_retire_parameter_set_input(
                Default::default(),
            ))),
            ClaimStageOperation::RetireParameterSet,
            2_usize,
        ),
    ];

    // Assert
    let [expected_finalizer_outer, expected_finalizer_extract] = std::array::from_fn(|_| {
        ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(build_claim_escrow_unconsumed_inputs(
            ClaimEscrowUnconsumedInputsOverrides {
                voucher: Some(build_claim_voucher_product(
                    ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        view: None,
                    },
                )),
                intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: None,
                    },
                )),
                handover_secret: Some(None),
            },
        )))
    });
    assert_key_payload_mismatch(
        "saga_finalizer_fresh_refused",
        finalizer_err,
        expected_finalizer_outer,
        expected_finalizer_extract,
    );
    let [expected_compensation_outer, expected_compensation_extract] = std::array::from_fn(|_| {
        ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            },
        )))
    });
    assert_key_payload_mismatch(
        "saga_compensation_fresh_refused",
        compensation_err,
        expected_compensation_outer,
        expected_compensation_extract,
    );
    for (scope, resume_payload) in resume_payloads {
        assert!(!resume_payload.envelope().is_fresh());
        assert_eq!(resume_payload.operation(), None);
        assert_eq!(resume_payload.input_slot_forms(), None);
        assert_eq!(
            resume_payload.to_string(),
            format!(
                "ClaimStagePayload(scope={}, envelope=ResumeByKey)",
                scope.name()
            )
        );
        assert_eq!(
            resume_payload.into_unconsumed_inputs(),
            ClaimStageUnconsumedInputs::None
        );
    }

    assert!(inner_fresh_payload.envelope().is_fresh());
    assert_eq!(
        inner_fresh_payload.operation(),
        Some(ClaimStageOperation::PublishSuccessor)
    );
    assert_eq!(inner_fresh_payload.idempotency_key(), &inner_key);
    assert!(inner_fresh_payload.to_string().contains("Fresh"));
    let inner_debug = format!("{inner_fresh_payload:?}");
    assert!(inner_debug.contains("ClaimStagePayload"));
    assert!(!inner_debug.contains("bytes"));
    let parts = inner_fresh_payload.into_parts();
    assert_eq!(parts.idempotency_key, inner_key);
    assert!(parts.envelope.is_fresh());

    for (input, expected_op, expected_slots) in all_five_inputs {
        let payload = ClaimStagePayload::try_new(build_claim_stage_payload_constructor_params(
            ClaimStagePayloadConstructorParamsOverrides {
                envelope: Some(ClaimStageInvocationEnvelope::Fresh(Box::new(input))),
                ..Default::default()
            },
        ))
        .expect("fresh StageExecution valid");
        assert_eq!(payload.operation(), Some(expected_op));
        assert_eq!(
            payload.input_slot_forms().map(|m| m.len()),
            Some(expected_slots)
        );
        assert!(!payload.into_unconsumed_inputs().is_empty());
    }
} // payload_enforces_saga_resume_only_and_projects_all_five_input_arms
