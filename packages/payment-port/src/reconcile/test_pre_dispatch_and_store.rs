//! Unit tests for pre-dispatch member, timestamp, outcome-form, and acceptance branches of [`super::reconcile_payment_lease`].

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclaration, OutcomeOutputSlotDeclarationConstructorParams,
    SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::acceptance::PaymentCompositionRefusal;
use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, PaymentIdentifier,
    PaymentMemberDeclarationOverrides, build_checked_payment_amount,
    build_payment_member_declaration,
};

use super::test_support_ports::{ScriptedPaymentPort, into_shared_payment_port, poll_ready_future};
use super::{
    PaymentReconcileDepsOverrides, PaymentReconcileError, PaymentReconcileParamsOverrides,
    PaymentReconcilePayloadOverrides, PaymentReconcileRegisteredMemberOverrides,
    ReconcilePaymentLeaseFn, build_payment_reconcile_deps, build_payment_reconcile_params,
    build_payment_reconcile_payload, build_payment_reconcile_registered_member,
    reconcile_payment_lease,
};

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-UNSELECTED-MEMBER@v2
/// Contract: reconcile_payment_lease refuses both unregistered and miskeyed PaymentIdentifier entries ahead of acceptance, store resume, or payment-port calls.
/// Arrange: empty deps payment_members map and a map keyed by Native holding a ContractAsset declaration.
/// Act: invoke reconcile_payment_lease via ReconcilePaymentLeaseFn on both deps tables.
/// Assert: both calls return exact UnselectedMember { identifier: Native } with zero payment-port calls.
#[test]
fn reconcile_refuses_missing_and_miskeyed_payment_member() {
    // Arrange
    let fn_ptr: ReconcilePaymentLeaseFn = reconcile_payment_lease;
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let empty_deps = build_payment_reconcile_deps(PaymentReconcileDepsOverrides::default());
    let payment_port = ScriptedPaymentPort::new(Vec::new(), Vec::new());
    let mismatched_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        ..Default::default()
    });
    let miskeyed_deps = build_payment_reconcile_deps(PaymentReconcileDepsOverrides {
        payment_members: Some(BTreeMap::from([(
            PaymentIdentifier::Native,
            build_payment_reconcile_registered_member(
                into_shared_payment_port(Arc::clone(&payment_port)),
                PaymentReconcileRegisteredMemberOverrides {
                    declaration: Some(mismatched_decl),
                },
            ),
        )])),
        ..Default::default()
    });

    // Act
    let missing_res = poll_ready_future(fn_ptr(&empty_deps, params.clone(), payload));
    let miskeyed_res = poll_ready_future(fn_ptr(&miskeyed_deps, params, payload));

    // Assert
    let expected = Err(PaymentReconcileError::UnselectedMember {
        identifier: PaymentIdentifier::Native,
    });
    assert_eq!(missing_res, expected);
    assert_eq!(miskeyed_res, expected);
    assert_eq!(payment_port.inspect_calls(), 0);
    assert_eq!(payment_port.invoke_calls(), 0);
} // reconcile_refuses_missing_and_miskeyed_payment_member

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-INVALID-TIMESTAMPS@v2
/// Contract: reconcile_payment_lease refuses zero observed_at_unix_seconds, zero reconciled_at_unix_millis, and causally inverted reconciled_at_unix_millis < execution_key.issued_at_unix_millis() ahead of store or port calls.
/// Arrange: registered Native member with three invalid timestamp payloads (observed=0, reconciled=0, and reconciled=issued-1).
/// Act: invoke reconcile_payment_lease on each invalid payload.
/// Assert: every case returns exact InvalidReconcileTimestamp with zero payment-port calls.
#[test]
fn reconcile_refuses_zero_and_causally_inverted_timestamps() {
    // Arrange
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let base_payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let issued = base_payload.execution_key.issued_at_unix_millis();
    let payment_port = ScriptedPaymentPort::new(Vec::new(), Vec::new());
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let deps = build_payment_reconcile_deps(PaymentReconcileDepsOverrides {
        payment_members: Some(BTreeMap::from([(
            PaymentIdentifier::Native,
            build_payment_reconcile_registered_member(
                into_shared_payment_port(Arc::clone(&payment_port)),
                PaymentReconcileRegisteredMemberOverrides {
                    declaration: Some(decl),
                },
            ),
        )])),
        ..Default::default()
    });
    let cases = [
        (0_u64, base_payload.reconciled_at_unix_millis),
        (base_payload.observed_at_unix_seconds, 0_u64),
        (
            base_payload.observed_at_unix_seconds,
            issued.saturating_sub(1),
        ),
    ];

    // Act & Assert
    for (observed_at_unix_seconds, reconciled_at_unix_millis) in cases {
        let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides {
            execution_key: Some(base_payload.execution_key),
            observed_at_unix_seconds: Some(observed_at_unix_seconds),
            reconciled_at_unix_millis: Some(reconciled_at_unix_millis),
            ..Default::default()
        });
        let res = poll_ready_future(reconcile_payment_lease(&deps, params.clone(), payload));
        assert_eq!(
            res,
            Err(PaymentReconcileError::InvalidReconcileTimestamp {
                observed_at_unix_seconds,
                reconciled_at_unix_millis,
                key_issued_at_unix_millis: issued,
            })
        );
    }
    assert_eq!(payment_port.inspect_calls(), 0);
} // reconcile_refuses_zero_and_causally_inverted_timestamps

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-INVALID-EXPECTED-OUTCOME-FORM
/// Contract: reconcile_payment_lease refuses non-OutputProducts and single-use-output expected_outcome_form ahead of acceptance or store calls.
/// Arrange: valid Native deps/payload paired with an ObservedSettlement expected_outcome_form and a PublicSingleUseClaimOnce expected_outcome_form.
/// Act: invoke reconcile_payment_lease on both invalid outcome forms.
/// Assert: both calls return exact InvalidExpectedOutcomeForm { expected_version: V1 } with zero payment-port calls.
#[test]
fn reconcile_refuses_non_output_products_and_single_use_expected_outcome_forms() {
    // Arrange
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let payment_port = ScriptedPaymentPort::new(Vec::new(), Vec::new());
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let deps = build_payment_reconcile_deps(PaymentReconcileDepsOverrides {
        payment_members: Some(BTreeMap::from([(
            PaymentIdentifier::Native,
            build_payment_reconcile_registered_member(
                into_shared_payment_port(Arc::clone(&payment_port)),
                PaymentReconcileRegisteredMemberOverrides {
                    declaration: Some(decl),
                },
            ),
        )])),
        ..Default::default()
    });
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let single_use_slot =
        OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
            slot_index: 0,
            custody_mode: OutputSlotCustodyMode::PublicSingleUseClaimOnce,
            single_use_custody_form: Some(SingleUseCustodySlotForm::SignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            )),
        })
        .expect("valid single-use output slot declaration");
    let single_use_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: single_use_slot,
        });

    // Act & Assert
    for bad_form in [observed_form, single_use_form] {
        let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
            expected_outcome_form: Some(bad_form),
            ..Default::default()
        });
        let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));
        assert_eq!(
            res,
            Err(PaymentReconcileError::InvalidExpectedOutcomeForm {
                expected_version: SettlementOutcomeRecordVersion::V1,
            })
        );
    }
    assert_eq!(payment_port.inspect_calls(), 0);
} // reconcile_refuses_non_output_products_and_single_use_expected_outcome_forms

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-RECONCILE-ACCEPTANCE-REFUSED
/// Contract: reconcile_payment_lease invokes admit_payment_composition ahead of store or port calls and propagates PaymentCompositionRefusal unchanged.
/// Arrange: valid Native deps/payload with inverted min_payment_amount > max_payment_amount.
/// Act: invoke reconcile_payment_lease.
/// Assert: returns exact CompositionRefusal(InvertedAmountBounds { .. }) with Error::source matching PaymentCompositionRefusal and zero payment-port calls.
#[test]
fn reconcile_propagates_pre_dispatch_composition_refusal_unchanged() {
    // Arrange
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(50_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000),
    });
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides {
        min_payment_amount: Some(min_amount),
        max_payment_amount: Some(max_amount),
        ..Default::default()
    });
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let payment_port = ScriptedPaymentPort::new(Vec::new(), Vec::new());
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let deps = build_payment_reconcile_deps(PaymentReconcileDepsOverrides {
        payment_members: Some(BTreeMap::from([(
            PaymentIdentifier::Native,
            build_payment_reconcile_registered_member(
                into_shared_payment_port(Arc::clone(&payment_port)),
                PaymentReconcileRegisteredMemberOverrides {
                    declaration: Some(decl),
                },
            ),
        )])),
        ..Default::default()
    });

    // Act
    let res = poll_ready_future(reconcile_payment_lease(&deps, params, payload));

    // Assert
    let expected_refusal = PaymentCompositionRefusal::InvertedAmountBounds {
        min_payment_amount: min_amount,
        max_payment_amount: max_amount,
    };
    assert_eq!(
        res,
        Err(PaymentReconcileError::CompositionRefusal(Box::new(
            expected_refusal.clone()
        )))
    );
    let err = res.expect_err("expected composition refusal");
    assert_eq!(
        err.source()
            .and_then(|s| s.downcast_ref::<PaymentCompositionRefusal>()),
        Some(&expected_refusal)
    );
    assert_eq!(payment_port.inspect_calls(), 0);
} // reconcile_propagates_pre_dispatch_composition_refusal_unchanged
