//! Unit tests for [`PaymentReconcileEscalationReason`], secret-free `Debug`/`Display`/`PartialEq`/`Error::source`, builders, and [`mock_reconcile_payment_lease`] in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
    RecoveredSingleUseInputs,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::acceptance::PaymentCompositionRefusal;
use crate::declaration::{
    PaymentDeclarationError, PaymentIdentifier, PaymentLockIdConstructorParamsOverrides,
    PaymentLockLifecycleState, PaymentOperationKind, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParams, build_payment_lock_id,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentReceiptSlot,
};

use super::test_support_ports::{
    ScriptedPaymentPort, TestOpaqueMemberError, build_signed_intent_for_form,
    into_shared_payment_port, poll_ready_future,
};
use super::{
    PaymentReconcileDepsOverrides, PaymentReconcileError, PaymentReconcileEscalationOverrides,
    PaymentReconcileEscalationReason, PaymentReconcileObservedFailureOverrides,
    PaymentReconcileOutcome, PaymentReconcileParamsOverrides, PaymentReconcilePayloadOverrides,
    PaymentReconcileRegisteredMemberOverrides, PaymentReconcileReplayOutcomeOverrides,
    PaymentReconcileSettledOutputOverrides, ReconcilePaymentLeaseFn, build_payment_reconcile_deps,
    build_payment_reconcile_escalation, build_payment_reconcile_observed_failure,
    build_payment_reconcile_params, build_payment_reconcile_payload,
    build_payment_reconcile_registered_member, build_payment_reconcile_replay_outcome,
    build_payment_reconcile_settled_output, mock_reconcile_payment_lease,
};

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-ESCALATION-REASON-SPELLING, BRANCH-ESCALATION-REASON-WIRE-CODE
/// Contract: PaymentReconcileEscalationReason::ALL lists all four closed variants in strictly ascending derived Ord and nonzero wire_code order with distinct snake-case spellings.
/// Arrange: reversed PaymentReconcileEscalationReason::ALL array.
/// Act: insert into a BTreeSet, inspect adjacent Ord pairs, and map name() and wire_code() across ALL.
/// Assert: BTreeSet order equals ALL, adjacent pairs satisfy a < b and a.wire_code() < b.wire_code(), wire codes equal [1, 2, 3, 4], and spellings match canonical snake-case names.
#[test]
fn escalation_reason_orders_spellings_and_wire_codes_canonically() {
    // Arrange
    let mut reversed = PaymentReconcileEscalationReason::ALL;
    reversed.reverse();

    // Act
    let ordered: Vec<PaymentReconcileEscalationReason> =
        BTreeSet::from(reversed).into_iter().collect();
    let names = PaymentReconcileEscalationReason::ALL.map(PaymentReconcileEscalationReason::name);
    let codes =
        PaymentReconcileEscalationReason::ALL.map(PaymentReconcileEscalationReason::wire_code);

    // Assert
    assert_eq!(ordered.as_slice(), &PaymentReconcileEscalationReason::ALL);
    for pair in PaymentReconcileEscalationReason::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert_eq!(codes, [1_u8, 2_u8, 3_u8, 4_u8]);
    assert_eq!(
        names,
        [
            "lock_attributes_contradict_plan",
            "settlement_tier_below_minimum",
            "external_state_advanced_past_lock",
            "precondition_lock_absent",
        ]
    );
} // escalation_reason_orders_spellings_and_wire_codes_canonically

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-ESCALATION-REASON-ADMIT-KNOWN-NAME, BRANCH-ESCALATION-REASON-REFUSE-UNKNOWN-NAME, BRANCH-ESCALATION-REASON-ADMIT-KNOWN-WIRE-CODE, BRANCH-ESCALATION-REASON-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every declared PaymentReconcileEscalationReason variant and fail closed on unknown spellings, 0_u8, and out-of-range wire codes.
/// Arrange: all four canonical variants plus unknown name "LOCK_ATTRIBUTES_CONTRADICT_PLAN" and wire codes 0_u8, 5_u8, and 255_u8.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on valid and invalid inputs.
/// Assert: all declared variants round-trip identically and invalid inputs return exact UnknownEscalationReasonName and UnknownEscalationReasonWireCode errors.
#[test]
fn escalation_reason_boundary_admission_admits_known_and_refuses_unknown() {
    // Arrange
    let invalid_names = ["", "LOCK_ATTRIBUTES_CONTRADICT_PLAN", "unknown_reason"];
    let invalid_codes = [0_u8, 5_u8, u8::MAX];

    // Act & Assert
    for variant in PaymentReconcileEscalationReason::ALL {
        let by_name = PaymentReconcileEscalationReason::try_from_name(variant.name());
        let try_str = PaymentReconcileEscalationReason::try_from(variant.name());
        let by_code = PaymentReconcileEscalationReason::try_from_wire_code(variant.wire_code());
        let try_u8 = PaymentReconcileEscalationReason::try_from(variant.wire_code());
        assert_eq!(by_name, Ok(variant));
        assert_eq!(try_str, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(try_u8, Ok(variant));
    }
    for bad_name in invalid_names {
        let res = PaymentReconcileEscalationReason::try_from_name(bad_name);
        assert_eq!(
            res,
            Err(PaymentReconcileError::UnknownEscalationReasonName {
                unrecognized_name: bad_name.to_owned(),
            })
        );
    }
    for bad_code in invalid_codes {
        let res = PaymentReconcileEscalationReason::try_from_wire_code(bad_code);
        assert_eq!(
            res,
            Err(PaymentReconcileError::UnknownEscalationReasonWireCode {
                wire_code: bad_code,
            })
        );
    }
} // escalation_reason_boundary_admission_admits_known_and_refuses_unknown

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2, BRANCH-FORMAT-SECRET-FREE-AND-ERROR-SOURCE
/// Contract: PaymentReconcileRegisteredMember omits opaque port state in Debug, PaymentReconcileObservedFailure and PaymentReconcileOutcome compare move-only single-use fields via constant-time equality with form-descriptor-only Debug, and PaymentReconcileError delegates Error::source across all six callee-error arms while returning None on all nine owned arms.
/// Arrange: a ScriptedPaymentPort with private sentinel, two PaymentReconcileObservedFailure values holding EvmEip712 vs PqNativeMlDsa87 UnconsumedPaymentInputs, and all fifteen PaymentReconcileError variants including opaque member sources.
/// Act: format Debug/Display strings, compare outcomes and errors via PartialEq, and inspect Error::source and opaque downcasts.
/// Assert: private port sentinel is absent from Debug, identical observed failures compare equal while distinct single-use intents compare unequal, callee-error variants expose their exact inner errors and downcastable opaque sources, and owned variants return None from Error::source with secret-free Display text.
#[test]
fn formatting_equality_and_error_source_preserve_secret_free_diagnostics() {
    // Arrange
    let port = ScriptedPaymentPort::new(Vec::new(), Vec::new());
    let member = build_payment_reconcile_registered_member(
        into_shared_payment_port(port),
        PaymentReconcileRegisteredMemberOverrides::default(),
    );
    let evm_intent_a =
        UnconsumedPaymentInputs::from_signed_intent(UnconsumedPaymentInputsConstructorParams {
            signed_intent: build_signed_intent_for_form(SignedIntentFormDescriptor::EvmEip712),
        });
    let evm_intent_b =
        UnconsumedPaymentInputs::from_signed_intent(UnconsumedPaymentInputsConstructorParams {
            signed_intent: build_signed_intent_for_form(SignedIntentFormDescriptor::EvmEip712),
        });
    let pq_intent =
        UnconsumedPaymentInputs::from_signed_intent(UnconsumedPaymentInputsConstructorParams {
            signed_intent: build_signed_intent_for_form(
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            ),
        });
    let obs_a =
        build_payment_reconcile_observed_failure(PaymentReconcileObservedFailureOverrides {
            recovered_inputs: Some(Some(evm_intent_a)),
            ..Default::default()
        });
    let obs_b =
        build_payment_reconcile_observed_failure(PaymentReconcileObservedFailureOverrides {
            recovered_inputs: Some(Some(evm_intent_b)),
            ..Default::default()
        });
    let obs_pq =
        build_payment_reconcile_observed_failure(PaymentReconcileObservedFailureOverrides {
            recovered_inputs: Some(Some(pq_intent)),
            ..Default::default()
        });
    let payment_err = PaymentError::try_from_member_source(PaymentMemberErrorParams {
        disposition: PaymentDisposition::AmbiguousInFlightFailure,
        member_id: Some(PaymentIdentifier::Native),
        operation_kind: Some(PaymentOperationKind::CreateLock),
        lock_id: None,
        source: Box::new(TestOpaqueMemberError { label: "pay-rpc" }),
        unconsumed_inputs: None,
    })
    .expect("valid payment member error");
    let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        member_identifier: None,
        source: Box::new(TestOpaqueMemberError { label: "store-io" }),
        unconsumed_single_use_slots: Vec::new(),
    });
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());
    let err_payment = PaymentReconcileError::PaymentPort(Box::new(payment_err));
    let err_store = PaymentReconcileError::IdempotencyStore(Box::new(store_err));
    let err_comp = PaymentReconcileError::CompositionRefusal(Box::new(
        PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
            operation_kind: PaymentOperationKind::ReleaseOnDelivery,
        },
    ));
    let err_decl = PaymentReconcileError::Declaration(PaymentDeclarationError::ZeroPaymentAmount);
    let err_prim =
        PaymentReconcileError::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroIssueTimestamp);
    let err_store_decl = PaymentReconcileError::IdempotencyDeclaration(
        IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
    );
    let owned_errors = [
        PaymentReconcileError::UnknownEscalationReasonName {
            unrecognized_name: "bad".to_owned(),
        },
        PaymentReconcileError::UnknownEscalationReasonWireCode { wire_code: 9 },
        PaymentReconcileError::UnselectedMember {
            identifier: PaymentIdentifier::ContractAsset,
        },
        PaymentReconcileError::InvalidReconcileTimestamp {
            observed_at_unix_seconds: 0,
            reconciled_at_unix_millis: 100,
            key_issued_at_unix_millis: 200,
        },
        PaymentReconcileError::InvalidExpectedOutcomeForm {
            expected_version: SettlementOutcomeRecordVersion::V1,
        },
        PaymentReconcileError::StoreOutputArmMismatch {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            actual_operation: IdempotencyStoreOperationKind::PurgeExpiredRecords,
        },
        PaymentReconcileError::MalformedLockSnapshot {
            lock_id,
            lifecycle_state: PaymentLockLifecycleState::Absent,
            rejected_slot: PaymentReceiptSlot::PaymentAsset,
        },
        PaymentReconcileError::NonConformantSettlementOutput {
            lock_id,
            rejected_slot: PaymentReceiptSlot::OutcomeEnvelope,
        },
        PaymentReconcileError::NonConformantReleasedCustody {
            lock_id,
            released_inputs: Box::new(RecoveredSingleUseInputs::from_custody_slots(Vec::new())),
        },
    ];

    // Act
    let member_debug = format!("{member:?}");
    let obs_debug = format!("{obs_a:?}");
    let outcome_a = PaymentReconcileOutcome::SettledObservedFailure(Box::new(obs_a));
    let outcome_b = PaymentReconcileOutcome::SettledObservedFailure(Box::new(obs_b));
    let outcome_pq = PaymentReconcileOutcome::SettledObservedFailure(Box::new(obs_pq));
    let outcome_debug = format!("{outcome_a:?}");
    let payment_opaque = err_payment
        .source()
        .and_then(|s| s.downcast_ref::<PaymentError>())
        .and_then(|e| e.downcast_member_source::<TestOpaqueMemberError>());
    let store_opaque = err_store
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
        .and_then(|e| e.downcast_member_source::<TestOpaqueMemberError>());
    let comp_src = err_comp
        .source()
        .and_then(|s| s.downcast_ref::<PaymentCompositionRefusal>());
    let decl_src = err_decl
        .source()
        .and_then(|s| s.downcast_ref::<PaymentDeclarationError>());
    let prim_src = err_prim
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>());
    let store_decl_src = err_store_decl
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyStoreDeclarationError>());

    // Assert
    assert!(member_debug.contains("PaymentReconcileRegisteredMember"));
    assert!(!member_debug.contains("SCRIPTED_PAYMENT_PORT_PRIVATE_SENTINEL_7E1B"));
    assert!(obs_debug.contains("EvmEip712"));
    assert!(outcome_debug.contains("SettledObservedFailure"));
    assert_eq!(outcome_a, outcome_b);
    assert_ne!(outcome_a, outcome_pq);
    assert_eq!(
        payment_opaque,
        Some(&TestOpaqueMemberError { label: "pay-rpc" })
    );
    assert_eq!(
        store_opaque,
        Some(&TestOpaqueMemberError { label: "store-io" })
    );
    assert_eq!(
        comp_src,
        Some(
            &PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
                operation_kind: PaymentOperationKind::ReleaseOnDelivery,
            }
        )
    );
    assert_eq!(decl_src, Some(&PaymentDeclarationError::ZeroPaymentAmount));
    assert_eq!(
        prim_src,
        Some(&IdempotencyPrimitiveError::ZeroIssueTimestamp)
    );
    assert_eq!(
        store_decl_src,
        Some(&IdempotencyStoreDeclarationError::InvalidNamespaceSyntax)
    );
    for owned in &owned_errors {
        assert!(owned.source().is_none());
        assert!(!owned.to_string().is_empty());
        assert!(!format!("{owned:?}").is_empty());
    }
    assert_eq!(
        owned_errors[8],
        PaymentReconcileError::NonConformantReleasedCustody {
            lock_id,
            released_inputs: Box::new(RecoveredSingleUseInputs::from_custody_slots(Vec::new())),
        }
    );
} // formatting_equality_and_error_source_preserve_secret_free_diagnostics

/// Covers: XA-03@v2, LC-05@v2, LC-10@v2, BS28@v2
/// Contract: test-support builders construct valid default instances for every owned struct and mock_reconcile_payment_lease coerces to ReconcilePaymentLeaseFn resolving to ReconciledOutput defaults.
/// Arrange: zero-override calls to every build_payment_reconcile_* builder and a ReconcilePaymentLeaseFn function pointer to mock_reconcile_payment_lease.
/// Act: invoke mock_reconcile_payment_lease through ReconcilePaymentLeaseFn and poll the returned Send future to completion.
/// Assert: all built outcomes compare equal to expected defaults and mock_reconcile_payment_lease resolves to Ok(PaymentReconcileOutcome::ReconciledOutput).
#[test]
fn builders_and_function_mock_produce_valid_defaults() {
    // Arrange
    let deps = build_payment_reconcile_deps(PaymentReconcileDepsOverrides::default());
    let params = build_payment_reconcile_params(PaymentReconcileParamsOverrides::default());
    let payload = build_payment_reconcile_payload(PaymentReconcilePayloadOverrides::default());
    let replay =
        build_payment_reconcile_replay_outcome(PaymentReconcileReplayOutcomeOverrides::default());
    let settled =
        build_payment_reconcile_settled_output(PaymentReconcileSettledOutputOverrides::default());
    let escalation =
        build_payment_reconcile_escalation(PaymentReconcileEscalationOverrides::default());
    let fn_ptr: ReconcilePaymentLeaseFn = mock_reconcile_payment_lease;

    // Act
    let outcome = poll_ready_future(fn_ptr(&deps, params, payload));

    // Assert
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<super::PaymentReconcileRegisteredMember>();
    assert_send_sync_static::<super::PaymentReconcileDeps>();
    assert_send_sync_static::<super::PaymentReconcileObservedFailure>();
    assert_send_sync_static::<PaymentReconcileOutcome>();
    assert_send_sync_static::<PaymentReconcileError>();
    assert_eq!(replay.operation_kind, PaymentOperationKind::CreateLock);
    assert_eq!(
        escalation.reason,
        PaymentReconcileEscalationReason::LockAttributesContradictPlan
    );
    assert_eq!(
        outcome,
        Ok(PaymentReconcileOutcome::ReconciledOutput(Box::new(settled)))
    );
} // builders_and_function_mock_produce_valid_defaults
