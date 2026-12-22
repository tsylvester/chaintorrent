//! Unit tests for `call_delivery_stage` member success forwarding, cancel-safe polling, and member error preservation (`CD-01` to `CD-06`, `CD-08`).

use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
    build_resale_transfer_form,
};
use crate::error::{
    AmbiguousInFlightMemberErrorParams, DeliveryStageCapabilityIdentifier, DeliveryStageError,
    DeliveryStageRecoveryAction, PreEffectDeliveryDisposition, PreEffectMemberErrorParams,
    SettledPostEffectMemberErrorParams,
};
use crate::port::{
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, DeliveryStageOutput,
    build_delivery_stage_port_payload, build_mint_delivery_input, build_mint_delivery_output,
};

use super::call_delivery_stage;
use super::interface::DeliveryStageCallParams;
use super::mock::build_delivery_stage_call_params;
use super::test::{
    CapturedTelemetry, SampleConcreteMemberError, ScriptedDeliveryStagePort,
    capture_with_telemetry, conformant_delivery_port, deps_with_port, poll_to_ready,
    recover_from_fresh,
};
use super::test_fixtures::{coherent_resume_case, full_member_declaration};

fn assert_member_error_telemetry(
    telemetry: &CapturedTelemetry,
    disposition: &str,
    failed_capability: &str,
    expect_has_inputs: bool,
    forbidden_opaque_text: &str,
) {
    assert_eq!(telemetry.active_depth, 0);
    let span = telemetry
        .spans
        .iter()
        .find(|s| s.name == "delivery_stage_call")
        .expect("delivery_stage_call span recorded");
    assert_eq!(
        span.fields.get("member_id").map(String::as_str),
        Some("settlement_delivery")
    );
    assert_eq!(
        span.fields.get("operation_kind").map(String::as_str),
        Some("mint")
    );
    assert_eq!(
        span.fields.get("envelope_kind").map(String::as_str),
        Some("fresh")
    );
    let event = telemetry
        .events
        .first()
        .expect("error outcome event emitted");
    assert!(event.fields.contains_key("duration_micros"));
    assert_eq!(event.fields.get("outcome").map(String::as_str), Some("err"));
    assert_eq!(
        event.fields.get("disposition").map(String::as_str),
        Some(disposition)
    );
    assert_eq!(
        event.fields.get("failed_capability").map(String::as_str),
        Some(failed_capability)
    );
    assert_eq!(
        event.fields.get("has_member_source").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        event
            .fields
            .get("has_unconsumed_inputs")
            .map(String::as_str),
        Some(if expect_has_inputs { "true" } else { "false" })
    );
    let rendered = format!("{telemetry:?}");
    assert!(!rendered.contains(forbidden_opaque_text));
}

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, BRANCH-CALL-MEMBER-SUCCESS
/// Contract: admitted Fresh and Compensable ResumeByKey calls delegate to IDeliveryStagePort::invoke inside a cancel-safe polling span wrapper, emit structured ok telemetry with duration_micros, and return Ok(output) unchanged without wrapping or leaking span guards across Pending polls or drop.
/// Arrange: a multi-poll conformant port yielding Pending twice before Ready, tested across Fresh Mint, Compensable SagaFinalizer/SagaCompensation ResumeByKey, and a dropped in-flight future.
/// Act: poll admitted futures across Pending -> Ready transitions under scoped telemetry capture and drop one Pending future early.
/// Assert: Fresh Mint returns exact MintDeliveryOutput with delivery_stage_call span and ok event (duration_micros, output_kind, observed_tier), Compensable hooks return Finalized/Compensated, and dropping an in-flight Pending future leaves active span depth at 0.
#[test]
fn call_delivery_stage_forwards_member_success_and_is_cancel_safe() {
    // Arrange
    let deps = deps_with_port(conformant_delivery_port().with_pending_polls(2));
    let declaration = full_member_declaration(true);
    let mint_params = build_delivery_stage_call_params(Default::default());
    let mint_payload = build_delivery_stage_port_payload(Default::default());
    let resale_form =
        DeliveryStageFormDescriptor::ResaleTransfer(build_resale_transfer_form(Default::default()));
    let finalizer_case = coherent_resume_case(
        &declaration,
        resale_form,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
    );
    let comp_case = coherent_resume_case(
        &declaration,
        resale_form,
        ExecutionIdempotencyScopeKind::SagaCompensation,
    );

    // Act
    let (mint_res, mint_tel) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(&deps, mint_params, mint_payload))
    });
    let mint_out = mint_res.expect("admitted Fresh Mint must succeed");
    let fin_out = poll_to_ready(call_delivery_stage(
        &deps,
        DeliveryStageCallParams {
            identifier: DeliveryStageIdentifier::SettlementDelivery,
            port_params: finalizer_case.port_params,
        },
        finalizer_case.payload,
    ))
    .expect("Compensable SagaFinalizer ResumeByKey must succeed");
    let comp_out = poll_to_ready(call_delivery_stage(
        &deps,
        DeliveryStageCallParams {
            identifier: DeliveryStageIdentifier::SettlementDelivery,
            port_params: comp_case.port_params,
        },
        comp_case.payload,
    ))
    .expect("Compensable SagaCompensation ResumeByKey must succeed");

    // Cancel safety: poll once (Pending), then drop cleanly under telemetry capture.
    let (first_poll, cancel_tel) = capture_with_telemetry(|| {
        let mut cx = Context::from_waker(Waker::noop());
        let mut cancel_fut = call_delivery_stage(
            &deps,
            mint_params,
            build_delivery_stage_port_payload(Default::default()),
        );
        let poll_res = cancel_fut.as_mut().poll(&mut cx);
        drop(cancel_fut);
        poll_res
    });

    // Assert
    assert_eq!(
        mint_out,
        DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(Default::default())))
    );
    assert_eq!(mint_tel.active_depth, 0);
    assert!(mint_tel.enter_count >= 3);
    let mint_span = mint_tel
        .spans
        .iter()
        .find(|s| s.name == "delivery_stage_call")
        .expect("delivery_stage_call span recorded");
    assert_eq!(
        mint_span.fields.get("member_id").map(String::as_str),
        Some("settlement_delivery")
    );
    assert_eq!(
        mint_span.fields.get("operation_kind").map(String::as_str),
        Some("mint")
    );
    assert_eq!(
        mint_span.fields.get("envelope_kind").map(String::as_str),
        Some("fresh")
    );
    let mint_ev = mint_tel.events.first().expect("ok outcome event emitted");
    assert!(mint_ev.fields.contains_key("duration_micros"));
    assert_eq!(
        mint_ev.fields.get("outcome").map(String::as_str),
        Some("ok")
    );
    assert_eq!(
        mint_ev.fields.get("output_kind").map(String::as_str),
        Some("mint")
    );
    assert_eq!(
        mint_ev.fields.get("observed_tier").map(String::as_str),
        Some("hard")
    );
    assert!(matches!(
        fin_out,
        DeliveryStageOutput::Finalized(ref r)
            if r.operation_kind == DeliveryStageOperationKind::ResaleTransfer
    ));
    assert!(matches!(
        comp_out,
        DeliveryStageOutput::Compensated(ref r)
            if r.operation_kind == DeliveryStageOperationKind::ResaleTransfer
    ));
    assert!(matches!(first_poll, Poll::Pending));
    assert_eq!(cancel_tel.active_depth, 0);
    assert!(cancel_tel.events.is_empty());
} // call_delivery_stage_forwards_member_success_and_is_cancel_safe

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, BRANCH-CALL-MEMBER-ERROR
/// Contract: call_delivery_stage forwards Err(error) from IDeliveryStagePort::invoke unchanged, preserving DeliveryStageDisposition, uniquely owned opaque member_source for reference downcasting, closed refusal detail, and moved single-use inputs, while emitting secret-free error telemetry omitting opaque member error text.
/// Arrange: three scripted ports returning (a) PreEffectFailure with opaque SampleConcreteMemberError and recovered single-use inputs, (b) SettledPostEffectFailure with opaque source, and (c) AmbiguousInFlightFailure with opaque source.
/// Act: invoke call_delivery_stage against each scripted port under scoped telemetry capture.
/// Assert: each returned DeliveryStageError equals the whole expected outer error, downcasts to the exact SampleConcreteMemberError, preserves recovered single-use inputs exclusively on pre-effect failure, and emits error telemetry with duration_micros omitting opaque member error text.
#[test]
fn call_delivery_stage_forwards_member_errors_unchanged_with_opaque_source_and_recovery() {
    // Arrange
    let pre_effect_deps = deps_with_port(ScriptedDeliveryStagePort::new(|_, payload| {
        let unconsumed_inputs = match payload.envelope {
            DeliveryStageInvocationEnvelope::Fresh(fresh) => recover_from_fresh(fresh),
            DeliveryStageInvocationEnvelope::ResumeByKey(_) => None,
        };
        Err(DeliveryStageError::from_pre_effect_member_source(
            PreEffectMemberErrorParams {
                disposition: PreEffectDeliveryDisposition::PreEffectFailure,
                operation_kind: DeliveryStageOperationKind::Mint,
                failed_capability: DeliveryStageCapabilityIdentifier::DeliveryProof,
                recovery_action: DeliveryStageRecoveryAction::VerifyRecipientKeysAndStatement,
                source: Box::new(SampleConcreteMemberError {
                    detail: String::from("prover-pre-effect-check"),
                }),
                unconsumed_inputs,
            },
        ))
    }));
    let settled_deps = deps_with_port(ScriptedDeliveryStagePort::new(|_, _| {
        Err(DeliveryStageError::from_settled_post_effect_member_source(
            SettledPostEffectMemberErrorParams {
                operation_kind: DeliveryStageOperationKind::Mint,
                failed_capability: DeliveryStageCapabilityIdentifier::LedgerChain,
                recovery_action: DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay,
                source: Box::new(SampleConcreteMemberError {
                    detail: String::from("settled-post-effect-check"),
                }),
            },
        ))
    }));
    let ambiguous_deps = deps_with_port(ScriptedDeliveryStagePort::new(|_, _| {
        Err(DeliveryStageError::from_ambiguous_in_flight_member_source(
            AmbiguousInFlightMemberErrorParams {
                operation_kind: DeliveryStageOperationKind::Mint,
                failed_capability: DeliveryStageCapabilityIdentifier::LedgerChain,
                source: Box::new(SampleConcreteMemberError {
                    detail: String::from("in-flight-timeout"),
                }),
            },
        ))
    }));
    let params = build_delivery_stage_call_params(Default::default());
    let expected_pre_err =
        DeliveryStageError::from_pre_effect_member_source(PreEffectMemberErrorParams {
            disposition: PreEffectDeliveryDisposition::PreEffectFailure,
            operation_kind: DeliveryStageOperationKind::Mint,
            failed_capability: DeliveryStageCapabilityIdentifier::DeliveryProof,
            recovery_action: DeliveryStageRecoveryAction::VerifyRecipientKeysAndStatement,
            source: Box::new(SampleConcreteMemberError {
                detail: String::from("prover-pre-effect-check"),
            }),
            unconsumed_inputs: recover_from_fresh(DeliveryStageFreshInput::Mint(Box::new(
                build_mint_delivery_input(Default::default()),
            ))),
        });
    let expected_settled_err = DeliveryStageError::from_settled_post_effect_member_source(
        SettledPostEffectMemberErrorParams {
            operation_kind: DeliveryStageOperationKind::Mint,
            failed_capability: DeliveryStageCapabilityIdentifier::LedgerChain,
            recovery_action: DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay,
            source: Box::new(SampleConcreteMemberError {
                detail: String::from("settled-post-effect-check"),
            }),
        },
    );
    let expected_ambiguous_err = DeliveryStageError::from_ambiguous_in_flight_member_source(
        AmbiguousInFlightMemberErrorParams {
            operation_kind: DeliveryStageOperationKind::Mint,
            failed_capability: DeliveryStageCapabilityIdentifier::LedgerChain,
            source: Box::new(SampleConcreteMemberError {
                detail: String::from("in-flight-timeout"),
            }),
        },
    );

    // Act
    let (pre_res, pre_tel) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(
            &pre_effect_deps,
            params,
            build_delivery_stage_port_payload(Default::default()),
        ))
    });
    let pre_err = pre_res.expect_err("pre-effect error must propagate");
    let (settled_res, settled_tel) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(
            &settled_deps,
            params,
            build_delivery_stage_port_payload(Default::default()),
        ))
    });
    let settled_err = settled_res.expect_err("settled post-effect error must propagate");
    let (ambiguous_res, ambiguous_tel) = capture_with_telemetry(|| {
        poll_to_ready(call_delivery_stage(
            &ambiguous_deps,
            params,
            build_delivery_stage_port_payload(Default::default()),
        ))
    });
    let ambiguous_err = ambiguous_res.expect_err("ambiguous in-flight error must propagate");

    // Assert
    assert_eq!(pre_err, expected_pre_err);
    assert_eq!(
        pre_err.downcast_member_source::<SampleConcreteMemberError>(),
        Some(&SampleConcreteMemberError {
            detail: String::from("prover-pre-effect-check"),
        })
    );
    assert_eq!(
        pre_err.into_unconsumed_inputs(),
        expected_pre_err.into_unconsumed_inputs()
    );
    assert_member_error_telemetry(
        &pre_tel,
        "pre_effect_failure",
        "delivery_proof",
        true,
        "prover-pre-effect-check",
    );

    assert_eq!(settled_err, expected_settled_err);
    assert_eq!(
        settled_err.downcast_member_source::<SampleConcreteMemberError>(),
        Some(&SampleConcreteMemberError {
            detail: String::from("settled-post-effect-check"),
        })
    );
    assert!(settled_err.into_unconsumed_inputs().is_none());
    assert_member_error_telemetry(
        &settled_tel,
        "settled_post_effect_failure",
        "ledger_chain",
        false,
        "settled-post-effect-check",
    );

    assert_eq!(ambiguous_err, expected_ambiguous_err);
    assert_eq!(
        ambiguous_err.downcast_member_source::<SampleConcreteMemberError>(),
        Some(&SampleConcreteMemberError {
            detail: String::from("in-flight-timeout"),
        })
    );
    assert!(ambiguous_err.into_unconsumed_inputs().is_none());
    assert_member_error_telemetry(
        &ambiguous_tel,
        "ambiguous_in_flight_failure",
        "ledger_chain",
        false,
        "in-flight-timeout",
    );
} // call_delivery_stage_forwards_member_errors_unchanged_with_opaque_source_and_recovery
