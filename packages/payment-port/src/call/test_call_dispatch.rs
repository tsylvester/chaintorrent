//! Unit tests covering port error propagation, post-dispatch receipt conformance verification, and `Fresh` / `ResumeByKey` success paths of [`super::call_payment`].

use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, PaymentCallEnvelope,
    PaymentCallPayloadOverrides, PaymentFreshInput, PaymentIdentifier, PaymentLockLifecycleState,
    PaymentMemberDeclarationOverrides, PaymentOperationKind, PaymentPlanParamsOverrides,
    PaymentResumeByKeyRequestOverrides, PaymentSettlementOutput,
    RefundPaymentOnExpiryRequestOverrides, ReleasePaymentOnDeliveryRequestOverrides,
    UnconsumedPaymentInputsConstructorParamsOverrides, build_checked_payment_amount,
    build_payment_call_payload, build_payment_member_declaration, build_payment_plan_params,
    build_payment_resume_by_key_request, build_refund_payment_on_expiry_request,
    build_release_payment_on_delivery_request, build_unconsumed_payment_inputs,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentReceiptSlot,
    PaymentRefusalDetail, PaymentRefusalErrorParams, StubPaymentMemberError,
    StubPaymentMemberErrorOverrides, build_stub_payment_member_error,
};
use crate::port::IPaymentPort;

use super::test_harness::{HarnessFault, HarnessPaymentPort, poll_ready, v1_version};
use super::{
    PaymentCallDeps, PaymentCallDepsOverrides, PaymentCallParamsOverrides, build_payment_call_deps,
    build_payment_call_params, call_payment,
};

fn build_deps_with_fault(
    member_id: PaymentIdentifier,
    fault: HarnessFault,
) -> (PaymentCallDeps, Arc<HarnessPaymentPort>) {
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(member_id),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000_000),
    });
    let port = Arc::new(HarnessPaymentPort::new(decl, min_amount, max_amount, fault));
    let cloned: Arc<HarnessPaymentPort> = Arc::clone(&port);
    let trait_handle: Arc<dyn IPaymentPort> = cloned;
    let deps = build_payment_call_deps(
        BTreeMap::from([(member_id, trait_handle)]),
        PaymentCallDepsOverrides::default(),
    );
    (deps, port)
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CALL-PORT-ERROR-PROPAGATED@v2
/// Contract: call_payment propagates adapter-raised PaymentError unchanged across all four dispositions, preserving opaque member sources for typed downcasting and preserving moved UnconsumedPaymentInputs on recoverable dispositions.
/// Arrange: four HarnessPaymentPort instances raising StubPaymentMemberError under ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Act: invoke call_payment on each port with a valid Fresh CreateLock payload.
/// Assert: each port is invoked once, each error equals the whole expected PaymentError, opaque StubPaymentMemberError downcasts equal the whole expected member error, and UnconsumedPaymentInputs survives solely on ValueRefusal and PreEffectFailure.
#[test]
fn call_payment_propagates_port_errors_with_opaque_source_and_recovery_intact() {
    // Arrange
    let params = build_payment_call_params(PaymentCallParamsOverrides::default());

    // Act & Assert
    for disposition in PaymentDisposition::ALL {
        let (deps, port) = build_deps_with_fault(
            PaymentIdentifier::Native,
            HarnessFault::ReturnMemberError(disposition),
        );
        let payload = build_payment_call_payload(PaymentCallPayloadOverrides::default());
        let lock_id = payload.envelope.lock_id();
        let expected_member_err =
            build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
                member_id: Some(PaymentIdentifier::Native),
                operation_kind: Some(PaymentOperationKind::CreateLock),
                detail: Some("injected harness member failure".to_owned()),
            });
        let make_expected_unconsumed = || {
            if disposition.admits_unconsumed_input_recovery() {
                Some(build_unconsumed_payment_inputs(
                    UnconsumedPaymentInputsConstructorParamsOverrides {
                        signed_intent: Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides {
                                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                                view: None,
                            },
                        )),
                    },
                ))
            } else {
                None
            }
        };
        let expected_outer = match PaymentError::try_from_member_source(PaymentMemberErrorParams {
            disposition,
            member_id: Some(PaymentIdentifier::Native),
            operation_kind: Some(PaymentOperationKind::CreateLock),
            lock_id: Some(lock_id),
            source: Box::new(expected_member_err.clone()),
            unconsumed_inputs: make_expected_unconsumed(),
        }) {
            Ok(err) => err,
            Err(_) => unreachable!("expected member error parameters satisfy invariants"),
        };

        let res = poll_ready(call_payment(&deps, params.clone(), payload));
        assert_eq!(port.invoke_call_count(), 1);
        assert!(matches!(res, Ok(Err(_))));
        if let Ok(Err(err)) = res {
            assert_eq!(err, expected_outer);
            assert_eq!(
                err.downcast_member_source::<StubPaymentMemberError>(),
                Some(&expected_member_err)
            );
            let recovered = err.into_unconsumed_inputs();
            assert_eq!(recovered, make_expected_unconsumed());
        }
    }
} // call_payment_propagates_port_errors_with_opaque_source_and_recovery_intact

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSED@v2
/// Contract: call_payment refuses non-conforming settled receipts with SettledPostEffectFailure ReceiptFormRefusal naming OutputForm, PaymentAsset, or OutcomeEnvelope in canonical precedence order and attaches None unconsumed inputs.
/// Arrange: faulty HarnessPaymentPort instances corrupting output variant, lock_id, settled_tier, payment_asset_id, and both lock_id + payment_asset_id simultaneously.
/// Act: invoke call_payment on each faulty port with a valid Fresh CreateLock payload.
/// Assert: each port is invoked once, every refusal equals the exact SettledPostEffectFailure PaymentError with the canonical expected_slot (OutputForm ahead of PaymentAsset on multi-fault), and unconsumed_inputs is None.
#[test]
fn call_payment_refuses_non_conforming_settled_outputs_in_canonical_slot_order() {
    // Arrange
    let params = build_payment_call_params(PaymentCallParamsOverrides::default());
    let cases = [
        (
            HarnessFault::CorruptOutputVariant,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            HarnessFault::CorruptOutputLockId,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            HarnessFault::CorruptOutputTierBelowMin,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            HarnessFault::CorruptOutputAsset,
            PaymentReceiptSlot::PaymentAsset,
        ),
        (
            HarnessFault::CorruptMultiOutputFormAndAsset,
            PaymentReceiptSlot::OutputForm,
        ),
    ];

    // Act & Assert
    for (fault, expected_slot) in cases {
        let (deps, port) = build_deps_with_fault(PaymentIdentifier::Native, fault);
        let payload = build_payment_call_payload(PaymentCallPayloadOverrides::default());
        let lock_id = payload.envelope.lock_id();
        let res = poll_ready(call_payment(&deps, params.clone(), payload));
        assert_eq!(port.invoke_call_count(), 1);
        let expected_err = match PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
            disposition: PaymentDisposition::SettledPostEffectFailure,
            member_id: Some(PaymentIdentifier::Native),
            operation_kind: Some(PaymentOperationKind::CreateLock),
            lock_id: Some(lock_id),
            detail: PaymentRefusalDetail::ReceiptFormRefusal { expected_slot },
            unconsumed_inputs: None,
        }) {
            Ok(err) => err,
            Err(_) => unreachable!("SettledPostEffectFailure ReceiptFormRefusal is valid"),
        };
        assert!(matches!(res, Ok(Err(_))));
        if let Ok(Err(actual)) = res {
            assert_eq!(actual, expected_err);
            assert!(actual.into_unconsumed_inputs().is_none());
        }
    }
} // call_payment_refuses_non_conforming_settled_outputs_in_canonical_slot_order

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CALL-FRESH-SUCCESS@v2, BRANCH-CALL-RESUME-SUCCESS@v2
/// Contract: call_payment succeeds on valid Fresh Lock, Release, and Refund calls and on key-only ResumeByKey calls, returning conforming PaymentSettlementOutput receipts preserving lifecycle_state, lock_id, payment_asset_id, and V1 outcome_envelope.
/// Arrange: valid Native PaymentCallDeps and Fresh + ResumeByKey payloads across CreateLock, ReleaseOnDelivery, and RefundOnExpiry.
/// Act: execute each Fresh call followed by its corresponding ResumeByKey replay via call_payment.
/// Assert: all six calls resolve Ok with matching Locked, Released, and Refunded variants, lifecycle states, lock IDs, and V1 outcome envelopes.
#[test]
fn call_payment_succeeds_across_fresh_and_resume_lock_release_and_refund() {
    // Arrange
    let (deps, port) = build_deps_with_fault(PaymentIdentifier::Native, HarnessFault::None);

    let lock_params = build_payment_call_params(PaymentCallParamsOverrides::default());
    let lock_payload = build_payment_call_payload(PaymentCallPayloadOverrides::default());
    let lock_ctx = lock_payload.context;
    let lock_id = lock_payload.envelope.lock_id();
    let lock_output_form = match &lock_payload.envelope {
        PaymentCallEnvelope::Fresh(fresh) => fresh.input_form().expected_output_form(v1_version()),
        PaymentCallEnvelope::ResumeByKey(r) => r.expected_output_form,
    };

    let release_params = build_payment_call_params(PaymentCallParamsOverrides {
        plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
            ..PaymentPlanParamsOverrides::default()
        })),
        ..PaymentCallParamsOverrides::default()
    });
    let release_req = build_release_payment_on_delivery_request(
        ReleasePaymentOnDeliveryRequestOverrides::default(),
    );
    let release_output_form = release_req.input_form.expected_output_form(v1_version());
    let release_payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
            PaymentFreshInput::Release(release_req),
        ))),
        ..PaymentCallPayloadOverrides::default()
    });
    let release_ctx = release_payload.context;

    let refund_params = build_payment_call_params(PaymentCallParamsOverrides {
        plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            operation_kind: Some(PaymentOperationKind::RefundOnExpiry),
            ..PaymentPlanParamsOverrides::default()
        })),
        ..PaymentCallParamsOverrides::default()
    });
    let refund_req =
        build_refund_payment_on_expiry_request(RefundPaymentOnExpiryRequestOverrides::default());
    let refund_output_form = refund_req.input_form.expected_output_form(v1_version());
    let refund_payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
            PaymentFreshInput::Refund(refund_req),
        ))),
        ..PaymentCallPayloadOverrides::default()
    });
    let refund_ctx = refund_payload.context;

    // Act
    let lock_fresh = poll_ready(call_payment(&deps, lock_params.clone(), lock_payload));
    let lock_resume = poll_ready(call_payment(
        &deps,
        lock_params,
        build_payment_call_payload(PaymentCallPayloadOverrides {
            context: Some(lock_ctx),
            envelope: Some(PaymentCallEnvelope::ResumeByKey(
                build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides {
                    operation_kind: Some(PaymentOperationKind::CreateLock),
                    lock_id: Some(lock_id),
                    expected_output_form: Some(lock_output_form),
                }),
            )),
        }),
    ));
    let release_fresh = poll_ready(call_payment(&deps, release_params.clone(), release_payload));
    let release_resume = poll_ready(call_payment(
        &deps,
        release_params,
        build_payment_call_payload(PaymentCallPayloadOverrides {
            context: Some(release_ctx),
            envelope: Some(PaymentCallEnvelope::ResumeByKey(
                build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides {
                    operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
                    lock_id: Some(lock_id),
                    expected_output_form: Some(release_output_form),
                }),
            )),
        }),
    ));
    let refund_fresh = poll_ready(call_payment(&deps, refund_params.clone(), refund_payload));
    let refund_resume = poll_ready(call_payment(
        &deps,
        refund_params,
        build_payment_call_payload(PaymentCallPayloadOverrides {
            context: Some(refund_ctx),
            envelope: Some(PaymentCallEnvelope::ResumeByKey(
                build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides {
                    operation_kind: Some(PaymentOperationKind::RefundOnExpiry),
                    lock_id: Some(lock_id),
                    expected_output_form: Some(refund_output_form),
                }),
            )),
        }),
    ));

    // Assert
    assert_eq!(port.invoke_call_count(), 6);
    assert!(matches!(
        lock_fresh,
        Ok(Ok(PaymentSettlementOutput::Locked(ref r)))
            if r.lock_id == lock_id
                && r.output_form.resulting_state() == PaymentLockLifecycleState::ProvisionalLocked
                && r.outcome_envelope.record_version() == v1_version()
    ));
    assert!(matches!(
        lock_resume,
        Ok(Ok(PaymentSettlementOutput::Locked(ref r)))
            if r.lock_id == lock_id
                && r.output_form == lock_output_form
                && r.output_form.resulting_state() == PaymentLockLifecycleState::ProvisionalLocked
                && r.outcome_envelope.record_version() == v1_version()
    ));
    assert!(matches!(
        release_fresh,
        Ok(Ok(PaymentSettlementOutput::Released(ref r)))
            if r.lock_id == lock_id
                && r.output_form.resulting_state() == PaymentLockLifecycleState::ReleasedToSeller
                && r.outcome_envelope.record_version() == v1_version()
    ));
    assert!(matches!(
        release_resume,
        Ok(Ok(PaymentSettlementOutput::Released(ref r)))
            if r.lock_id == lock_id
                && r.output_form == release_output_form
                && r.output_form.resulting_state() == PaymentLockLifecycleState::ReleasedToSeller
                && r.outcome_envelope.record_version() == v1_version()
    ));
    assert!(matches!(
        refund_fresh,
        Ok(Ok(PaymentSettlementOutput::Refunded(ref r)))
            if r.lock_id == lock_id
                && r.output_form.resulting_state() == PaymentLockLifecycleState::RefundedToBuyer
                && r.outcome_envelope.record_version() == v1_version()
    ));
    assert!(matches!(
        refund_resume,
        Ok(Ok(PaymentSettlementOutput::Refunded(ref r)))
            if r.lock_id == lock_id
                && r.output_form == refund_output_form
                && r.output_form.resulting_state() == PaymentLockLifecycleState::RefundedToBuyer
                && r.outcome_envelope.record_version() == v1_version()
    ));
} // call_payment_succeeds_across_fresh_and_resume_lock_release_and_refund
