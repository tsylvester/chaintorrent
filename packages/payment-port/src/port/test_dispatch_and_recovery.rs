//! Unit tests proving `dyn IPaymentPort` settlement dispatch and whole-error failure dispositions with opaque member error downcasting and constant-time single-use recovery in [`super`] (`LC-05`, `LC-10`, `RO-02`, `BS28`).

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;
use std::task::Poll;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, SettlementOutcomeRecordVersion,
    build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::{
    CreatePaymentLockRequestOverrides, ExpiryRefundTrigger, PaymentCallEnvelope,
    PaymentCallPayloadOverrides, PaymentFinalityMode, PaymentFreshInput, PaymentIdentifier,
    PaymentLockIdConstructorParamsOverrides, PaymentLockLifecycleState, PaymentOperationKind,
    PaymentResumeByKeyRequestOverrides, PaymentSettlementOutput,
    RefundPaymentOnExpiryRequestOverrides, ReleasePaymentOnDeliveryRequestOverrides,
    UnconsumedPaymentInputsConstructorParamsOverrides, build_create_payment_lock_request,
    build_payment_call_payload, build_payment_lock_id, build_payment_resume_by_key_request,
    build_refund_payment_on_expiry_request, build_release_payment_on_delivery_request,
    build_unconsumed_payment_inputs,
};
use crate::error::{
    PaymentDisposition, PaymentMemberErrorParamsOverrides, PaymentReceiptSlot,
    PaymentRecoveryAction, PaymentRefusalDetail, PaymentRefusalErrorParamsOverrides,
    StubPaymentMemberError, StubPaymentMemberErrorOverrides, build_payment_member_error,
    build_payment_refusal_error, build_stub_payment_member_error,
};

use super::test::{TestPaymentPortFixture, TestPortMode, poll_once};
use super::{IPaymentPort, PaymentPortParamsOverrides, build_payment_port_params};

fn into_ready<T>(poll: Poll<T>) -> Option<T> {
    match poll {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: borrowed &dyn IPaymentPort resolves Fresh CreateLock into a Compensable ProvisionalLocked receipt carrying DurableStoreCustody commit proof and V1 outcome envelope.
/// Arrange: TestPaymentPortFixture in Normal mode behind &dyn IPaymentPort, default PaymentPortParams, and default Fresh CreateLock PaymentCallPayload.
/// Act: invoke &dyn IPaymentPort::invoke and poll the returned Send future once.
/// Assert: future resolves Poll::Ready(Ok(Locked)) with expected lock_id, ProvisionalLocked state, Compensable finality, DurableStoreCustody commit mode, and V1 outcome record version.
#[test]
fn dyn_ipayment_port_executes_fresh_create_lock_via_borrowed_trait_object() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let concrete = TestPaymentPortFixture::new(TestPortMode::Normal, lock_id);
    let borrowed_port: &dyn IPaymentPort = &concrete;
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides::default());

    // Act
    let ready = into_ready(poll_once(borrowed_port.invoke(params, payload)));

    // Assert
    let Some(Ok(PaymentSettlementOutput::Locked(receipt))) = ready else {
        assert_eq!(
            ready.map(|res| res.map(|out| out.lifecycle_state())),
            Some(Ok(PaymentLockLifecycleState::ProvisionalLocked))
        );
        return;
    };
    assert_eq!(receipt.lock_id, lock_id);
    assert_eq!(
        receipt.output_form.resulting_state(),
        PaymentLockLifecycleState::ProvisionalLocked
    );
    assert_eq!(
        receipt.output_form.finality_mode(),
        PaymentFinalityMode::Compensable
    );
    assert_eq!(
        receipt.single_use_commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        receipt.outcome_envelope.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
} // dyn_ipayment_port_executes_fresh_create_lock_via_borrowed_trait_object

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: boxed Box<dyn IPaymentPort> resolves Fresh ReleaseOnDelivery into a Terminal ReleasedToSeller receipt carrying DurableStoreCustody commit proof and V1 outcome envelope.
/// Arrange: TestPaymentPortFixture in Normal mode behind Box<dyn IPaymentPort>, default PaymentPortParams, and Fresh ReleaseOnDelivery PaymentCallPayload.
/// Act: invoke Box<dyn IPaymentPort>::invoke and poll the returned Send future once.
/// Assert: future resolves Poll::Ready(Ok(Released)) with ReleasedToSeller state, Terminal finality, DurableStoreCustody commit mode, and V1 outcome record version.
#[test]
fn dyn_ipayment_port_executes_fresh_delivery_release_via_boxed_trait_object() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let boxed_port: Box<dyn IPaymentPort> =
        Box::new(TestPaymentPortFixture::new(TestPortMode::Normal, lock_id));
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        context: None,
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
            PaymentFreshInput::Release(build_release_payment_on_delivery_request(
                ReleasePaymentOnDeliveryRequestOverrides::default(),
            )),
        ))),
    });

    // Act
    let ready = into_ready(poll_once(boxed_port.invoke(params, payload)));

    // Assert
    let Some(Ok(PaymentSettlementOutput::Released(receipt))) = ready else {
        assert_eq!(
            ready.map(|res| res.map(|out| out.lifecycle_state())),
            Some(Ok(PaymentLockLifecycleState::ReleasedToSeller))
        );
        return;
    };
    assert_eq!(
        receipt.output_form.resulting_state(),
        PaymentLockLifecycleState::ReleasedToSeller
    );
    assert_eq!(
        receipt.output_form.finality_mode(),
        PaymentFinalityMode::Terminal
    );
    assert_eq!(
        receipt.single_use_commit_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        receipt.outcome_envelope.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
} // dyn_ipayment_port_executes_fresh_delivery_release_via_boxed_trait_object

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>> dispatches Fresh RefundOnExpiry across DeadlineLapsed and FreezeCutover into Terminal RefundedToBuyer receipts carrying V1 outcome envelopes.
/// Arrange: BTreeMap holding an Arc<dyn IPaymentPort> under PaymentIdentifier::Native, default PaymentPortParams, and two Fresh RefundOnExpiry payloads for DeadlineLapsed and FreezeCutover.
/// Act: look up PaymentIdentifier::Native in the BTreeMap, invoke both refund payloads, and poll each returned Send future once.
/// Assert: both futures resolve Poll::Ready(Ok(Refunded)) preserving DeadlineLapsed and FreezeCutover triggers, RefundedToBuyer state, Terminal finality, and V1 outcome record version.
#[test]
fn dyn_ipayment_port_executes_fresh_expiry_refund_triggers_via_btreemap_table() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let shared_port: Arc<dyn IPaymentPort> =
        Arc::new(TestPaymentPortFixture::new(TestPortMode::Normal, lock_id));
    let table: BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>> =
        BTreeMap::from([(PaymentIdentifier::Native, shared_port)]);
    let deadline_payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        context: None,
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
            PaymentFreshInput::Refund(build_refund_payment_on_expiry_request(
                RefundPaymentOnExpiryRequestOverrides {
                    refund_trigger: Some(ExpiryRefundTrigger::DeadlineLapsed),
                    ..RefundPaymentOnExpiryRequestOverrides::default()
                },
            )),
        ))),
    });
    let freeze_payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        context: None,
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
            PaymentFreshInput::Refund(build_refund_payment_on_expiry_request(
                RefundPaymentOnExpiryRequestOverrides {
                    refund_trigger: Some(ExpiryRefundTrigger::FreezeCutover),
                    ..RefundPaymentOnExpiryRequestOverrides::default()
                },
            )),
        ))),
    });

    // Act
    let Some(table_port) = table.get(&PaymentIdentifier::Native) else {
        assert!(table.contains_key(&PaymentIdentifier::Native));
        return;
    };
    let deadline_ready = into_ready(poll_once(
        table_port.invoke(params.clone(), deadline_payload),
    ));
    let freeze_ready = into_ready(poll_once(table_port.invoke(params, freeze_payload)));

    // Assert
    let Some(Ok(PaymentSettlementOutput::Refunded(deadline_receipt))) = deadline_ready else {
        assert_eq!(
            deadline_ready.map(|res| res.map(|out| out.lifecycle_state())),
            Some(Ok(PaymentLockLifecycleState::RefundedToBuyer))
        );
        return;
    };
    assert_eq!(
        deadline_receipt.refund_trigger,
        ExpiryRefundTrigger::DeadlineLapsed
    );
    assert_eq!(
        deadline_receipt.output_form.resulting_state(),
        PaymentLockLifecycleState::RefundedToBuyer
    );
    assert_eq!(
        deadline_receipt.output_form.finality_mode(),
        PaymentFinalityMode::Terminal
    );
    assert_eq!(
        deadline_receipt.outcome_envelope.record_version(),
        SettlementOutcomeRecordVersion::V1
    );

    let Some(Ok(PaymentSettlementOutput::Refunded(freeze_receipt))) = freeze_ready else {
        assert_eq!(
            freeze_ready.map(|res| res.map(|out| out.lifecycle_state())),
            Some(Ok(PaymentLockLifecycleState::RefundedToBuyer))
        );
        return;
    };
    assert_eq!(
        freeze_receipt.refund_trigger,
        ExpiryRefundTrigger::FreezeCutover
    );
    assert_eq!(
        freeze_receipt.output_form.resulting_state(),
        PaymentLockLifecycleState::RefundedToBuyer
    );
    assert_eq!(
        freeze_receipt.output_form.finality_mode(),
        PaymentFinalityMode::Terminal
    );
    assert_eq!(
        freeze_receipt.outcome_envelope.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
} // dyn_ipayment_port_executes_fresh_expiry_refund_triggers_via_btreemap_table

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: Arc<dyn IPaymentPort> resolves key-only ResumeByKey without re-supplying a single-use SignedIntentProduct.
/// Arrange: TestPaymentPortFixture in Normal mode behind Arc<dyn IPaymentPort>, default PaymentPortParams, and ResumeByKey PaymentCallPayload.
/// Act: invoke Arc<dyn IPaymentPort>::invoke with the ResumeByKey payload and poll once.
/// Assert: future resolves Poll::Ready(Ok(Locked)) matching the resumed lock_id, ProvisionalLocked state, Compensable finality, and V1 outcome record version.
#[test]
fn dyn_ipayment_port_executes_key_only_resume_via_shared_trait_object() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let shared_port: Arc<dyn IPaymentPort> =
        Arc::new(TestPaymentPortFixture::new(TestPortMode::Normal, lock_id));
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        context: None,
        envelope: Some(PaymentCallEnvelope::ResumeByKey(
            build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides::default()),
        )),
    });

    // Act
    let ready = into_ready(poll_once(shared_port.invoke(params, payload)));

    // Assert
    let Some(Ok(PaymentSettlementOutput::Locked(receipt))) = ready else {
        assert_eq!(
            ready.map(|res| res.map(|out| out.lifecycle_state())),
            Some(Ok(PaymentLockLifecycleState::ProvisionalLocked))
        );
        return;
    };
    assert_eq!(receipt.lock_id, lock_id);
    assert_eq!(
        receipt.output_form.resulting_state(),
        PaymentLockLifecycleState::ProvisionalLocked
    );
    assert_eq!(
        receipt.output_form.finality_mode(),
        PaymentFinalityMode::Compensable
    );
    assert_eq!(
        receipt.outcome_envelope.record_version(),
        SettlementOutcomeRecordVersion::V1
    );
} // dyn_ipayment_port_executes_key_only_resume_via_shared_trait_object

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: ValueRefusal returns the whole expected PaymentError carrying ReceiptFormRefusal(PaymentAsset) and moves the exact single-use SignedIntentProduct back intact via UnconsumedPaymentInputs.
/// Arrange: TestPaymentPortFixture in ValueRefusalAssetSlot mode behind Box<dyn IPaymentPort>, default PaymentPortParams, Fresh CreateLock payload carrying default SignedIntentProduct, and expected PaymentError and UnconsumedPaymentInputs.
/// Act: invoke Box<dyn IPaymentPort>::invoke, poll once, and split unconsumed inputs via extract_unconsumed_inputs.
/// Assert: returned PaymentError equals expected whole PaymentError with FixInputForm recovery action and zero member source, extracted UnconsumedPaymentInputs equals expected UnconsumedPaymentInputs under constant-time equality with EvmEip712 form, and post-extract error holds no unconsumed inputs.
#[test]
fn dyn_ipayment_port_returns_whole_value_refusal_and_unconsumed_inputs() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let port: Box<dyn IPaymentPort> = Box::new(TestPaymentPortFixture::new(
        TestPortMode::ValueRefusalAssetSlot,
        lock_id,
    ));
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        context: None,
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
            PaymentFreshInput::Lock(build_create_payment_lock_request(
                CreatePaymentLockRequestOverrides {
                    buyer_signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )),
                    ..CreatePaymentLockRequestOverrides::default()
                },
            )),
        ))),
    });
    let expected_err = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
        disposition: Some(PaymentDisposition::ValueRefusal),
        member_id: Some(Some(PaymentIdentifier::Native)),
        operation_kind: Some(Some(PaymentOperationKind::CreateLock)),
        lock_id: Some(Some(lock_id)),
        detail: Some(PaymentRefusalDetail::ReceiptFormRefusal {
            expected_slot: PaymentReceiptSlot::PaymentAsset,
        }),
        unconsumed_inputs: None,
    });
    let expected_unconsumed = build_unconsumed_payment_inputs(
        UnconsumedPaymentInputsConstructorParamsOverrides::default(),
    );

    // Act
    let ready = into_ready(poll_once(port.invoke(params, payload)));

    // Assert
    let Some(Err(err)) = ready else {
        assert_eq!(
            ready.map(|res| res.err().map(|e| e.disposition())),
            Some(Some(PaymentDisposition::ValueRefusal))
        );
        return;
    };
    assert_eq!(err, expected_err);
    assert!(!err.has_member_source());
    assert_eq!(err.recovery_action(), PaymentRecoveryAction::FixInputForm);
    let split = err.extract_unconsumed_inputs();
    let Some(unconsumed) = split.unconsumed_inputs else {
        assert!(split.error.has_unconsumed_inputs());
        return;
    };
    assert_eq!(unconsumed, expected_unconsumed);
    assert_eq!(
        unconsumed.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert!(!split.error.has_unconsumed_inputs());
} // dyn_ipayment_port_returns_whole_value_refusal_and_unconsumed_inputs

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: PreEffectFailure returns the whole expected PaymentError with a downcastable opaque StubPaymentMemberError and moves the exact single-use SignedIntentProduct back intact while preserving the opaque member source across extract_unconsumed_inputs.
/// Arrange: TestPaymentPortFixture in PreEffectInsufficientBalance mode behind Box<dyn IPaymentPort>, default PaymentPortParams, Fresh CreateLock payload carrying default SignedIntentProduct, and expected outer PaymentError, StubPaymentMemberError, and UnconsumedPaymentInputs.
/// Act: invoke Box<dyn IPaymentPort>::invoke, poll once, downcast the opaque source via downcast_member_source and Error::source, and split via extract_unconsumed_inputs.
/// Assert: returned PaymentError equals expected whole PaymentError with RecoverInputAndRetry recovery action, both downcasts equal expected StubPaymentMemberError, extracted UnconsumedPaymentInputs equals expected UnconsumedPaymentInputs under constant-time equality, and split.error retains the opaque member error.
#[test]
fn dyn_ipayment_port_returns_whole_pre_effect_member_error_and_unconsumed_inputs() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let port: Box<dyn IPaymentPort> = Box::new(TestPaymentPortFixture::new(
        TestPortMode::PreEffectInsufficientBalance,
        lock_id,
    ));
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        context: None,
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(
            PaymentFreshInput::Lock(build_create_payment_lock_request(
                CreatePaymentLockRequestOverrides {
                    buyer_signed_intent: Some(build_signed_intent_product(
                        SignedIntentConstructorParamsOverrides::default(),
                    )),
                    ..CreatePaymentLockRequestOverrides::default()
                },
            )),
        ))),
    });
    let expected_stub = build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
        member_id: Some(PaymentIdentifier::Native),
        operation_kind: Some(PaymentOperationKind::CreateLock),
        detail: Some("insufficient buyer balance".to_owned()),
    });
    let expected_err = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        disposition: Some(PaymentDisposition::PreEffectFailure),
        member_id: Some(Some(PaymentIdentifier::Native)),
        operation_kind: Some(Some(PaymentOperationKind::CreateLock)),
        lock_id: Some(Some(lock_id)),
        source: Some(Box::new(expected_stub.clone())),
        unconsumed_inputs: None,
    });
    let expected_unconsumed = build_unconsumed_payment_inputs(
        UnconsumedPaymentInputsConstructorParamsOverrides::default(),
    );

    // Act
    let ready = into_ready(poll_once(port.invoke(params, payload)));

    // Assert
    let Some(Err(err)) = ready else {
        assert_eq!(
            ready.map(|res| res.err().map(|e| e.disposition())),
            Some(Some(PaymentDisposition::PreEffectFailure))
        );
        return;
    };
    assert_eq!(err, expected_err);
    assert_eq!(
        err.recovery_action(),
        PaymentRecoveryAction::RecoverInputAndRetry
    );
    assert_eq!(
        err.downcast_member_source::<StubPaymentMemberError>(),
        Some(&expected_stub)
    );
    assert_eq!(
        err.source()
            .and_then(|src| src.downcast_ref::<StubPaymentMemberError>()),
        Some(&expected_stub)
    );
    let split = err.extract_unconsumed_inputs();
    let Some(unconsumed) = split.unconsumed_inputs else {
        assert!(split.error.has_unconsumed_inputs());
        return;
    };
    assert_eq!(unconsumed, expected_unconsumed);
    assert_eq!(
        split
            .error
            .downcast_member_source::<StubPaymentMemberError>(),
        Some(&expected_stub)
    );
} // dyn_ipayment_port_returns_whole_pre_effect_member_error_and_unconsumed_inputs

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: SettledPostEffectFailure carrying ReplayedFailure returns the whole expected PaymentError over data-only ObservedSettlementOutcome with InspectSettledOutcome recovery and zero unconsumed inputs.
/// Arrange: TestPaymentPortFixture in ReplayedSettledFailure mode behind Box<dyn IPaymentPort>, default PaymentPortParams, ResumeByKey payload, and expected whole PaymentError carrying ObservedSettlementOutcome.
/// Act: invoke Box<dyn IPaymentPort>::invoke and poll once.
/// Assert: returned PaymentError equals expected whole PaymentError with InspectSettledOutcome recovery action and into_unconsumed_inputs returns None.
#[test]
fn dyn_ipayment_port_returns_whole_replayed_settled_failure_without_unconsumed_inputs() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let port: Box<dyn IPaymentPort> = Box::new(TestPaymentPortFixture::new(
        TestPortMode::ReplayedSettledFailure,
        lock_id,
    ));
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        context: None,
        envelope: Some(PaymentCallEnvelope::ResumeByKey(
            build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides::default()),
        )),
    });
    let expected_err = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
        disposition: Some(PaymentDisposition::SettledPostEffectFailure),
        member_id: Some(Some(PaymentIdentifier::Native)),
        operation_kind: Some(Some(PaymentOperationKind::CreateLock)),
        lock_id: Some(Some(lock_id)),
        detail: Some(PaymentRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        }),
        unconsumed_inputs: Some(None),
    });

    // Act
    let ready = into_ready(poll_once(port.invoke(params, payload)));

    // Assert
    let Some(Err(err)) = ready else {
        assert_eq!(
            ready.map(|res| res.err().map(|e| e.disposition())),
            Some(Some(PaymentDisposition::SettledPostEffectFailure))
        );
        return;
    };
    assert_eq!(err, expected_err);
    assert_eq!(
        err.recovery_action(),
        PaymentRecoveryAction::InspectSettledOutcome
    );
    assert!(err.into_unconsumed_inputs().is_none());
} // dyn_ipayment_port_returns_whole_replayed_settled_failure_without_unconsumed_inputs

/// Covers: LC-05, LC-10, RO-02, BS28
/// Contract: AmbiguousInFlightFailure returns the whole expected PaymentError with a downcastable opaque StubPaymentMemberError, ReconcileInFlightLease recovery action, and zero unconsumed inputs.
/// Arrange: TestPaymentPortFixture in AmbiguousInFlight mode behind Box<dyn IPaymentPort>, default PaymentPortParams, ResumeByKey payload, and expected whole PaymentError and StubPaymentMemberError.
/// Act: invoke Box<dyn IPaymentPort>::invoke, poll once, and downcast the opaque source via downcast_member_source and Error::source.
/// Assert: returned PaymentError equals expected whole PaymentError with ReconcileInFlightLease recovery action, both downcasts equal expected StubPaymentMemberError, and into_unconsumed_inputs returns None.
#[test]
fn dyn_ipayment_port_returns_whole_ambiguous_in_flight_member_error_without_unconsumed_inputs() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let params = build_payment_port_params(PaymentPortParamsOverrides::default());
    let port: Box<dyn IPaymentPort> = Box::new(TestPaymentPortFixture::new(
        TestPortMode::AmbiguousInFlight,
        lock_id,
    ));
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        context: None,
        envelope: Some(PaymentCallEnvelope::ResumeByKey(
            build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides::default()),
        )),
    });
    let expected_stub = build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
        member_id: Some(PaymentIdentifier::Native),
        operation_kind: Some(PaymentOperationKind::CreateLock),
        detail: Some("settlement deadline expired while in flight".to_owned()),
    });
    let expected_err = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        disposition: Some(PaymentDisposition::AmbiguousInFlightFailure),
        member_id: Some(Some(PaymentIdentifier::Native)),
        operation_kind: Some(Some(PaymentOperationKind::CreateLock)),
        lock_id: Some(Some(lock_id)),
        source: Some(Box::new(expected_stub.clone())),
        unconsumed_inputs: Some(None),
    });

    // Act
    let ready = into_ready(poll_once(port.invoke(params, payload)));

    // Assert
    let Some(Err(err)) = ready else {
        assert_eq!(
            ready.map(|res| res.err().map(|e| e.disposition())),
            Some(Some(PaymentDisposition::AmbiguousInFlightFailure))
        );
        return;
    };
    assert_eq!(err, expected_err);
    assert_eq!(
        err.recovery_action(),
        PaymentRecoveryAction::ReconcileInFlightLease
    );
    assert_eq!(
        err.downcast_member_source::<StubPaymentMemberError>(),
        Some(&expected_stub)
    );
    assert_eq!(
        err.source()
            .and_then(|src| src.downcast_ref::<StubPaymentMemberError>()),
        Some(&expected_stub)
    );
    assert!(err.into_unconsumed_inputs().is_none());
} // dyn_ipayment_port_returns_whole_ambiguous_in_flight_member_error_without_unconsumed_inputs
