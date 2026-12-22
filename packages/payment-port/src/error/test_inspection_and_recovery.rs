//! Unit tests for `PaymentError` context accessors, opaque member-source downcasting, `recovery_action` mapping, and single-use input recovery in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    PaymentDeclarationError, PaymentIdentifier, PaymentLockIdConstructorParamsOverrides,
    PaymentOperationKind, UnconsumedPaymentInputsConstructorParamsOverrides, build_payment_lock_id,
    build_unconsumed_payment_inputs,
};

use super::{
    PaymentDisposition, PaymentError, PaymentErrorConstructionError,
    PaymentErrorConstructionErrorOverrides, PaymentErrorConstructionFailureKind,
    PaymentErrorIdentifierError, PaymentErrorRecoverySplit, PaymentMemberErrorParams,
    PaymentMemberErrorParamsOverrides, PaymentReceiptSlot, PaymentRecoveryAction,
    PaymentRefusalDetail, PaymentRefusalDetailKind, PaymentRefusalErrorParams,
    PaymentRefusalErrorParamsOverrides, StubPaymentMemberError, StubPaymentMemberErrorOverrides,
    build_payment_error_construction_error, build_payment_member_error,
    build_payment_refusal_error, build_stub_payment_member_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04, LC-05, RO-02, BRANCH-CAUSE-MEMBER-SOURCE-RECOVERY
/// Contract: a member-source PaymentError exposes exact context fields, reports has_member_source() == true, borrows its opaque source, downcasts to the exact concrete member error type while returning None on type mismatch, and returns None for refusal_detail and refusal_detail_kind.
/// Arrange: member-source PaymentError built with ContractAsset, RefundOnExpiry, custom PaymentLockId, and StubPaymentMemberError.
/// Act: read all context and cause accessors and invoke downcast_member_source for both matching StubPaymentMemberError and mismatched PaymentDeclarationError, plus static Send + Sync + 'static and pointer-size checks.
/// Assert: all context accessors match, has_member_source is true, member_source is Some, matching downcast yields Some(&expected_stub), mismatched downcast yields None, refusal_detail and refusal_detail_kind are None, all owned types are Send + Sync + 'static, and size_of::<PaymentError>() < 128.
#[test]
fn member_source_error_exposes_context_and_supports_typed_opaque_downcast() {
    // Arrange
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides {
        bytes: Some([0x5A; 64]),
    });
    let expected_stub = build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        operation_kind: Some(PaymentOperationKind::RefundOnExpiry),
        detail: Some("lock expiry refund rejected before broadcast".to_owned()),
    });
    let error = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        disposition: Some(PaymentDisposition::PreEffectFailure),
        member_id: Some(Some(PaymentIdentifier::ContractAsset)),
        operation_kind: Some(Some(PaymentOperationKind::RefundOnExpiry)),
        lock_id: Some(Some(lock_id)),
        source: Some(Box::new(expected_stub.clone())),
        unconsumed_inputs: Some(None),
    });

    // Act
    assert_send_sync_static::<PaymentError>();
    assert_send_sync_static::<PaymentErrorConstructionError>();
    assert_send_sync_static::<PaymentErrorIdentifierError>();
    assert_send_sync_static::<PaymentRefusalDetail>();
    assert_send_sync_static::<PaymentMemberErrorParams>();
    assert_send_sync_static::<PaymentRefusalErrorParams>();
    assert_send_sync_static::<PaymentErrorRecoverySplit>();
    let disposition = error.disposition();
    let member_id = error.member_id();
    let operation_kind = error.operation_kind();
    let actual_lock_id = error.lock_id();
    let has_member = error.has_member_source();
    let borrowed_member = error.member_source().is_some();
    let matched_downcast = error.downcast_member_source::<StubPaymentMemberError>();
    let mismatched_downcast = error.downcast_member_source::<PaymentDeclarationError>();
    let detail = error.refusal_detail();
    let detail_kind = error.refusal_detail_kind();

    // Assert
    assert!(std::mem::size_of::<PaymentError>() < 128);
    assert_eq!(disposition, PaymentDisposition::PreEffectFailure);
    assert_eq!(member_id, Some(PaymentIdentifier::ContractAsset));
    assert_eq!(operation_kind, Some(PaymentOperationKind::RefundOnExpiry));
    assert_eq!(actual_lock_id, Some(lock_id));
    assert!(has_member);
    assert!(borrowed_member);
    assert_eq!(matched_downcast, Some(&expected_stub));
    assert_eq!(mismatched_downcast, None);
    assert_eq!(detail, None);
    assert_eq!(detail_kind, None);
} // member_source_error_exposes_context_and_supports_typed_opaque_downcast

/// Covers: LC-05, LC-10, BS28, BRANCH-CAUSE-REFUSAL-DETAIL-ACCESS
/// Contract: a refusal-detail PaymentError reports has_member_source() == false, returns None from member_source and downcast_member_source, and returns exact refusal_detail and refusal_detail_kind.
/// Arrange: refusal-detail PaymentError built with ReceiptFormRefusal on PaymentAsset slot and None context optionals.
/// Act: inspect has_member_source, member_source, downcast_member_source, refusal_detail, refusal_detail_kind, and None context fields.
/// Assert: member-source accessors return false/None, refusal_detail matches expected detail, refusal_detail_kind equals ReceiptFormRefusal, and optional context fields return None.
#[test]
fn refusal_detail_error_exposes_detail_kind_and_no_member_source() {
    // Arrange
    let expected_detail = PaymentRefusalDetail::ReceiptFormRefusal {
        expected_slot: PaymentReceiptSlot::PaymentAsset,
    };
    let error = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
        disposition: Some(PaymentDisposition::ValueRefusal),
        member_id: Some(None),
        operation_kind: Some(None),
        lock_id: Some(None),
        detail: Some(expected_detail.clone()),
        unconsumed_inputs: Some(None),
    });

    // Act
    let has_member = error.has_member_source();
    let member_src = error.member_source();
    let downcast = error.downcast_member_source::<StubPaymentMemberError>();
    let detail = error.refusal_detail();
    let detail_kind = error.refusal_detail_kind();

    // Assert
    assert!(!has_member);
    assert!(member_src.is_none());
    assert_eq!(downcast, None);
    assert_eq!(detail, Some(&expected_detail));
    assert_eq!(
        detail_kind,
        Some(PaymentRefusalDetailKind::ReceiptFormRefusal)
    );
    assert_eq!(error.member_id(), None);
    assert_eq!(error.operation_kind(), None);
    assert_eq!(error.lock_id(), None);
} // refusal_detail_error_exposes_detail_kind_and_no_member_source

/// Covers: XA-04, LC-05, RO-02, BRANCH-RECOVERY-ACTION-MAPPING
/// Contract: PaymentError::recovery_action maps every valid (cause, disposition) pair to its exact concrete-independent safe PaymentRecoveryAction.
/// Arrange: complete table of all 16 valid (cause, disposition) combinations paired with their expected PaymentRecoveryAction.
/// Act: evaluate recovery_action() on each constructed PaymentError.
/// Assert: every constructed PaymentError returns the exact expected PaymentRecoveryAction.
#[test]
fn recovery_action_maps_every_valid_cause_and_disposition_pair() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::ValueRefusal),
                detail: Some(PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::InputForm,
                }),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::FixInputForm,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::PreEffectFailure),
                detail: Some(PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::SignedIntent,
                }),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::FixInputForm,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::SettledPostEffectFailure),
                detail: Some(PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::OutcomeEnvelope,
                }),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::InspectSettledOutcome,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::AmbiguousInFlightFailure),
                detail: Some(PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::OutputForm,
                }),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::ReconcileInFlightLease,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::ValueRefusal),
                detail: Some(PaymentRefusalDetail::Declaration(
                    PaymentDeclarationError::ZeroPaymentAmount,
                )),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::FixInputForm,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::PreEffectFailure),
                detail: Some(PaymentRefusalDetail::Declaration(
                    PaymentDeclarationError::ZeroPaymentLockId,
                )),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::FixInputForm,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::PreEffectFailure),
                detail: Some(PaymentRefusalDetail::UnselectedIdentifier {
                    identifier: PaymentIdentifier::Native,
                }),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::VerifyMemberSelection,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::PreEffectFailure),
                detail: Some(PaymentRefusalDetail::LiveLeaseConflict),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::WaitForActiveLease,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::ValueRefusal),
                detail: Some(PaymentRefusalDetail::KeyPayloadMismatch),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::UseFreshIdempotencyKey,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::PreEffectFailure),
                detail: Some(PaymentRefusalDetail::KeyPayloadMismatch),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::UseFreshIdempotencyKey,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::SettledPostEffectFailure),
                detail: Some(PaymentRefusalDetail::ReplayedFailure { outcome }),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::InspectSettledOutcome,
        ),
        (
            build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
                disposition: Some(PaymentDisposition::SettledPostEffectFailure),
                detail: Some(PaymentRefusalDetail::AlreadyClaimedSingleUseOutput),
                ..PaymentRefusalErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::InspectSettledOutcome,
        ),
        (
            build_payment_member_error(PaymentMemberErrorParamsOverrides {
                disposition: Some(PaymentDisposition::ValueRefusal),
                ..PaymentMemberErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::RecoverInputAndRetry,
        ),
        (
            build_payment_member_error(PaymentMemberErrorParamsOverrides {
                disposition: Some(PaymentDisposition::PreEffectFailure),
                ..PaymentMemberErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::RecoverInputAndRetry,
        ),
        (
            build_payment_member_error(PaymentMemberErrorParamsOverrides {
                disposition: Some(PaymentDisposition::SettledPostEffectFailure),
                ..PaymentMemberErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::InspectSettledOutcome,
        ),
        (
            build_payment_member_error(PaymentMemberErrorParamsOverrides {
                disposition: Some(PaymentDisposition::AmbiguousInFlightFailure),
                ..PaymentMemberErrorParamsOverrides::default()
            }),
            PaymentRecoveryAction::ReconcileInFlightLease,
        ),
    ];

    // Act
    let observed: Vec<(PaymentRecoveryAction, PaymentRecoveryAction)> = cases
        .iter()
        .map(|(error, expected)| (error.recovery_action(), *expected))
        .collect();

    // Assert
    for ((error, _), (actual, expected)) in cases.iter().zip(observed) {
        assert_eq!(actual, expected, "{error:?}");
    }
} // recovery_action_maps_every_valid_cause_and_disposition_pair

/// Covers: LC-05, RO-02, XA-04, BRANCH-SINGLE-USE-RECOVERY-PRESENT
/// Contract: when unconsumed single-use inputs are present on PaymentError or PaymentErrorConstructionError, inspection returns true/Some(form)/Some(&inputs), into_unconsumed_inputs moves Some(inputs) out, and extract_unconsumed_inputs splits out Some(inputs) while clearing error.unconsumed_inputs and preserving error context and opaque member source intact.
/// Arrange: two pre-effect member-source PaymentError instances carrying StubPaymentMemberError and Some(UnconsumedPaymentInputs), the second with ContractAsset, RefundOnExpiry, and a custom PaymentLockId, plus one PaymentErrorConstructionError carrying Some(UnconsumedPaymentInputs).
/// Act: inspect and consume the first PaymentError via into_unconsumed_inputs, split the second via extract_unconsumed_inputs, and inspect and consume the construction error.
/// Assert: inspection accessors report true and EvmEip712, both move extractors return exact UnconsumedPaymentInputs, and the split PaymentError has cleared unconsumed_inputs while retaining disposition, context, and exact StubPaymentMemberError downcast.
#[test]
fn single_use_recovery_extracts_present_inputs_preserving_error_and_opaque_source() {
    // Arrange
    let expected_inputs = build_unconsumed_payment_inputs(
        UnconsumedPaymentInputsConstructorParamsOverrides::default(),
    );
    let expected_stub = build_stub_payment_member_error(StubPaymentMemberErrorOverrides {
        detail: Some("buyer balance insufficient".to_owned()),
        ..StubPaymentMemberErrorOverrides::default()
    });
    let error_for_into = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        source: Some(Box::new(expected_stub.clone())),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let error_for_split = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        member_id: Some(Some(PaymentIdentifier::ContractAsset)),
        operation_kind: Some(Some(PaymentOperationKind::RefundOnExpiry)),
        lock_id: Some(Some(build_payment_lock_id(
            PaymentLockIdConstructorParamsOverrides {
                bytes: Some([0x5A; 64]),
            },
        ))),
        source: Some(Box::new(expected_stub.clone())),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let construction_err =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides::default());

    // Act
    let err_has = error_for_into.has_unconsumed_inputs();
    let err_form = error_for_into.unconsumed_input_form();
    let err_borrowed_matches = error_for_into.unconsumed_inputs() == Some(&expected_inputs);
    let moved_from_into = error_for_into.into_unconsumed_inputs();

    let split = error_for_split.extract_unconsumed_inputs();

    let c_has = construction_err.has_unconsumed_inputs();
    let c_form = construction_err.unconsumed_input_form();
    let c_borrowed_matches = construction_err.unconsumed_inputs() == Some(&expected_inputs);
    let moved_from_construction = construction_err.into_unconsumed_inputs();

    // Assert
    assert!(err_has);
    assert_eq!(err_form, Some(SignedIntentFormDescriptor::EvmEip712));
    assert!(err_borrowed_matches);
    assert_eq!(moved_from_into, Some(expected_inputs));

    assert!(!split.error.has_unconsumed_inputs());
    assert_eq!(split.error.unconsumed_input_form(), None);
    assert_eq!(split.error.unconsumed_inputs(), None);
    assert_eq!(
        split.error.disposition(),
        PaymentDisposition::PreEffectFailure
    );
    assert_eq!(
        split.error.member_id(),
        Some(PaymentIdentifier::ContractAsset)
    );
    assert_eq!(
        split.error.operation_kind(),
        Some(PaymentOperationKind::RefundOnExpiry)
    );
    assert_eq!(
        split.error.lock_id(),
        Some(build_payment_lock_id(
            PaymentLockIdConstructorParamsOverrides {
                bytes: Some([0x5A; 64]),
            }
        ))
    );
    assert_eq!(
        split
            .error
            .downcast_member_source::<StubPaymentMemberError>(),
        Some(&expected_stub)
    );
    assert_eq!(
        split.unconsumed_inputs,
        Some(build_unconsumed_payment_inputs(
            UnconsumedPaymentInputsConstructorParamsOverrides::default(),
        ))
    );

    assert!(c_has);
    assert_eq!(c_form, Some(SignedIntentFormDescriptor::EvmEip712));
    assert!(c_borrowed_matches);
    assert_eq!(
        moved_from_construction,
        Some(build_unconsumed_payment_inputs(
            UnconsumedPaymentInputsConstructorParamsOverrides::default(),
        ))
    );
} // single_use_recovery_extracts_present_inputs_preserving_error_and_opaque_source

/// Covers: LC-05, LC-10, BRANCH-SINGLE-USE-RECOVERY-ABSENT
/// Contract: when unconsumed single-use inputs are absent on PaymentError (including SettledPostEffectFailure, AmbiguousInFlightFailure, and ReplayedFailure) or PaymentErrorConstructionError, inspection returns false/None, into_unconsumed_inputs returns None, and extract_unconsumed_inputs returns unconsumed_inputs: None with error unchanged.
/// Arrange: settled ReplayedFailure PaymentError, ambiguous in-flight member-source PaymentError, and inputless PaymentErrorConstructionError.
/// Act: inspect and consume the settled error via into_unconsumed_inputs, split the in-flight error via extract_unconsumed_inputs, and inspect and consume the construction error.
/// Assert: every inspection returns false/None, into_unconsumed_inputs returns None, and extract_unconsumed_inputs returns unconsumed_inputs: None with error equal to its expected value.
#[test]
fn single_use_recovery_reports_absent_when_inputs_are_none() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed = build_payment_refusal_error(PaymentRefusalErrorParamsOverrides {
        disposition: Some(PaymentDisposition::SettledPostEffectFailure),
        detail: Some(PaymentRefusalDetail::ReplayedFailure { outcome }),
        unconsumed_inputs: Some(None),
        ..PaymentRefusalErrorParamsOverrides::default()
    });
    let in_flight = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        disposition: Some(PaymentDisposition::AmbiguousInFlightFailure),
        unconsumed_inputs: Some(None),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let expected_in_flight = build_payment_member_error(PaymentMemberErrorParamsOverrides {
        disposition: Some(PaymentDisposition::AmbiguousInFlightFailure),
        unconsumed_inputs: Some(None),
        ..PaymentMemberErrorParamsOverrides::default()
    });
    let construction_err =
        build_payment_error_construction_error(PaymentErrorConstructionErrorOverrides {
            kind: Some(
                PaymentErrorConstructionFailureKind::IncompatibleDispositionForDetail {
                    disposition: PaymentDisposition::ValueRefusal,
                    detail_kind: PaymentRefusalDetailKind::LiveLeaseConflict,
                },
            ),
            unconsumed_inputs: Some(None),
        });

    // Act
    let replayed_has = replayed.has_unconsumed_inputs();
    let replayed_form = replayed.unconsumed_input_form();
    let replayed_ref_none = replayed.unconsumed_inputs().is_none();
    let replayed_into = replayed.into_unconsumed_inputs();

    let split = in_flight.extract_unconsumed_inputs();

    let c_has = construction_err.has_unconsumed_inputs();
    let c_form = construction_err.unconsumed_input_form();
    let c_ref_none = construction_err.unconsumed_inputs().is_none();
    let c_into = construction_err.into_unconsumed_inputs();

    // Assert
    assert!(!replayed_has);
    assert_eq!(replayed_form, None);
    assert!(replayed_ref_none);
    assert_eq!(replayed_into, None);

    assert_eq!(split.unconsumed_inputs, None);
    assert_eq!(split.error, expected_in_flight);

    assert!(!c_has);
    assert_eq!(c_form, None);
    assert!(c_ref_none);
    assert_eq!(c_into, None);
} // single_use_recovery_reports_absent_when_inputs_are_none
