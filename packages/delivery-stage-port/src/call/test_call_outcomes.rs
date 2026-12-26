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
    SampleConcreteMemberError, ScriptedDeliveryStagePort, conformant_delivery_port, deps_with_port,
    poll_to_ready, recover_from_fresh,
};
use super::test_fixtures::{coherent_resume_case, full_member_declaration};

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-CALL-MEMBER-SUCCESS@v3
/// Contract: admitted Fresh and Compensable ResumeByKey calls delegate to IDeliveryStagePort::invoke without holding lock guards across polls and return Ok(output) unchanged, cancelling cleanly on early drop.
/// Arrange: a multi-poll conformant port yielding Pending twice before Ready, tested across Fresh Mint, Compensable SagaFinalizer/SagaCompensation ResumeByKey, and a dropped in-flight future.
/// Act: poll admitted futures across Pending -> Ready transitions and drop one Pending future early.
/// Assert: Fresh Mint returns exact MintDeliveryOutput, Compensable hooks return Finalized/Compensated, and dropping an in-flight Pending future cancels cleanly after returning Poll::Pending.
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
    let mint_out = poll_to_ready(call_delivery_stage(&deps, mint_params, mint_payload))
        .expect("admitted Fresh Mint must succeed");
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

    // Cancel safety: poll once (Pending), then drop cleanly.
    let mut cx = Context::from_waker(Waker::noop());
    let mut cancel_fut = call_delivery_stage(
        &deps,
        mint_params,
        build_delivery_stage_port_payload(Default::default()),
    );
    let first_poll = cancel_fut.as_mut().poll(&mut cx);
    drop(cancel_fut);

    // Assert
    assert_eq!(
        mint_out,
        DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(Default::default())))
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
} // call_delivery_stage_forwards_member_success_and_is_cancel_safe

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-CALL-MEMBER-ERROR@v3
/// Contract: call_delivery_stage forwards Err(error) from IDeliveryStagePort::invoke unchanged, preserving DeliveryStageDisposition, uniquely owned opaque member_source for reference downcasting, closed refusal detail, and moved single-use inputs.
/// Arrange: three scripted ports returning (a) PreEffectFailure with opaque SampleConcreteMemberError and recovered single-use inputs, (b) SettledPostEffectFailure with opaque source, and (c) AmbiguousInFlightFailure with opaque source.
/// Act: invoke call_delivery_stage against each scripted port.
/// Assert: each returned DeliveryStageError equals the whole expected outer error, downcasts to the exact SampleConcreteMemberError, and preserves recovered single-use inputs exclusively on pre-effect failure.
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
    let pre_err = poll_to_ready(call_delivery_stage(
        &pre_effect_deps,
        params,
        build_delivery_stage_port_payload(Default::default()),
    ))
    .expect_err("pre-effect error must propagate");
    let settled_err = poll_to_ready(call_delivery_stage(
        &settled_deps,
        params,
        build_delivery_stage_port_payload(Default::default()),
    ))
    .expect_err("settled post-effect error must propagate");
    let ambiguous_err = poll_to_ready(call_delivery_stage(
        &ambiguous_deps,
        params,
        build_delivery_stage_port_payload(Default::default()),
    ))
    .expect_err("ambiguous in-flight error must propagate");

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

    assert_eq!(settled_err, expected_settled_err);
    assert_eq!(
        settled_err.downcast_member_source::<SampleConcreteMemberError>(),
        Some(&SampleConcreteMemberError {
            detail: String::from("settled-post-effect-check"),
        })
    );
    assert!(settled_err.into_unconsumed_inputs().is_none());

    assert_eq!(ambiguous_err, expected_ambiguous_err);
    assert_eq!(
        ambiguous_err.downcast_member_source::<SampleConcreteMemberError>(),
        Some(&SampleConcreteMemberError {
            detail: String::from("in-flight-timeout"),
        })
    );
    assert!(ambiguous_err.into_unconsumed_inputs().is_none());
} // call_delivery_stage_forwards_member_errors_unchanged_with_opaque_source_and_recovery
