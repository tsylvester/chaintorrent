//! One-behavior-per-test unit tests for `Fresh` `SubmitIntent` execution, policy/nonce/liability refusals, and `RO-04`/`RO-05` telemetry capture.

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};
use submission_port::declaration::{
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPaymentClassForm,
};
use submission_port::error::{SubmissionDisposition, ValueRefusalRecoveryAction};
use submission_port::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionOutput, SubmissionPortParams,
    SubmissionPortPayload,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{
    PaymasterSponsorshipPolicyFault, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
};
use crate::settings::{
    PaymasterLiabilityBoundsOverrides, PaymasterSubmissionSettingsOverrides,
    build_paymaster_liability_bounds, build_paymaster_submission_settings,
};

use super::test::{
    build_test_inner_deps, conforming_test_transport, make_base_fresh_input, make_base_plan,
    make_exec_key, run_async,
};
use super::{
    PaymasterSubmissionAdapter, PaymasterSubmissionAdapterParamsOverrides,
    build_paymaster_submission_adapter_params,
};

/// Covers: RO-01@v3, RO-02@v2, LC-10, LC-13@v3, XA-03@v3, XA-11@v2, X33@v3, CR-09@v4, RO-04, RO-05, BRANCH-INVOKE-SUBMIT-FRESH-SUCCESS
/// Contract: fresh sponsored SubmitIntent succeeds with a ProvisionalReservation receipt and emits secret-free invoke span and receipt event with zero duration fields.
/// Arrange: PaymasterSubmissionAdapter wired with real inner concretes/substitutes and conforming test transport, armed telemetry-capture guard, and valid fresh Base Grant intent.
/// Act: invoke SubmitIntent with Fresh envelope.
/// Assert: returns Ok(SubmissionOutput::Receipt(_)), captures invoke span with member_identifier="paymaster" and funding_mode="sponsored", captures outcome="receipt" event, and emits zero duration fields.
#[test]
fn invoke_fresh_submit_success_emits_receipt_and_secret_free_telemetry() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter construction failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_submission_paymaster::adapter".to_owned()],
            max_records: 128,
        });
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            1_000,
        );
        let (fresh, _) = make_base_fresh_input(IntentActionKind::Grant, 1, 4_200_000_000, 1_000);

        // Act
        let out = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x11),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(fresh),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("fresh submit must succeed: {err}"));
        let captured = guard.finish();

        // Assert
        assert!(matches!(out, SubmissionOutput::Receipt(_)));
        assert!(captured.spans.iter().any(|s| {
            s.name == "adapter_submission_paymaster.invoke"
                && s.field("member_identifier") == Some("paymaster")
                && s.field("funding_mode") == Some("sponsored")
        }));
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("receipt"))
        );
        for event in &captured.events {
            assert!(event.field("duration_millis").is_none());
            assert!(event.field("duration_micros").is_none());
        }
    });
} // invoke_fresh_submit_success_emits_receipt_and_secret_free_telemetry

/// Covers: X33@v3, XA-04, RO-04, BRANCH-INVOKE-LIABILITY-QUOTA-OR-NONCE-REPLAY-REFUSED
/// Contract: reusing a committed explicit IntentNonce on a fresh stage key fails with ValueRefusal(IntentNonceReplayed) and recovers SignedIntentProduct equal in constant time.
/// Arrange: adapter with nonce 1 already committed, plus a second fresh intent reusing nonce 1 and an identical expected SignedIntentProduct copy.
/// Act: invoke SubmitIntent with the replayed nonce on a fresh stage key.
/// Assert: returns ValueRefusal, downcasts to PaymasterSubmissionError with IntentNonceReplayed, and recovers the exact SignedIntentProduct.
#[test]
fn invoke_fresh_submit_refuses_replayed_local_intent_nonce() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter construction failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            1_000,
        );
        let (first, _) = make_base_fresh_input(IntentActionKind::Grant, 1, 4_200_000_000, 1_000);
        let _ = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: plan.clone(),
                },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x12),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(first),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("initial submit must succeed: {err}"));
        let (replayed, _) = make_base_fresh_input(IntentActionKind::Grant, 1, 4_200_000_000, 1_000);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Grant, 1, 4_200_000_000, 1_000);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x13),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(replayed),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("replayed nonce must be refused"));

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(
            downcast.kind(),
            &PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::IntentNonceReplayed,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                action_kind: Some(IntentActionKind::Grant),
                chain_namespace: Some(Caip2ChainNamespace::Eip155),
            }
        );
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
    });
} // invoke_fresh_submit_refuses_replayed_local_intent_nonce

/// Covers: RO-02@v2, XA-04, BRANCH-INVOKE-ACCEPTANCE-OR-POLICY-REFUSED
/// Contract: sponsored SubmitIntent refuses IntentActionKind::Lock with ValueRefusal(UnsponsorableLockAction, FundSelfFundedRoute) recovering SignedIntentProduct intact.
/// Arrange: adapter with default settings, a Lock fresh intent, and an identical expected SignedIntentProduct copy.
/// Act: invoke SubmitIntent with the Lock intent.
/// Assert: returns ValueRefusal with FundSelfFundedRoute, downcasts to UnsponsorableLockAction, and recovers the exact SignedIntentProduct.
#[test]
fn invoke_fresh_submit_refuses_lock_action() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            100,
        );
        let (lock_fresh, _) = make_base_fresh_input(IntentActionKind::Lock, 1, 4_200_000_000, 100);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Lock, 1, 4_200_000_000, 100);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x31),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(lock_fresh),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("Lock action must be refused"));

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        assert_eq!(
            err.recovery_action(),
            ValueRefusalRecoveryAction::FundSelfFundedRoute.into_recovery_action()
        );
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(
            downcast.kind(),
            &PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::UnsponsorableLockAction,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                action_kind: Some(IntentActionKind::Lock),
                chain_namespace: Some(Caip2ChainNamespace::Eip155),
            }
        );
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
    });
} // invoke_fresh_submit_refuses_lock_action

/// Covers: RO-02@v2, XA-04, BRANCH-INVOKE-ACCEPTANCE-OR-POLICY-REFUSED
/// Contract: sponsored SubmitIntent refuses NonzeroPaidNative payment class with ValueRefusal(NonzeroPaidIntent, FundSelfFundedRoute) recovering SignedIntentProduct intact.
/// Arrange: adapter with default settings, a NonzeroPaidNative plan, a fresh Grant intent, and an identical expected SignedIntentProduct copy.
/// Act: invoke SubmitIntent with the nonzero paid plan.
/// Assert: returns ValueRefusal with FundSelfFundedRoute, downcasts to NonzeroPaidIntent, and recovers the exact SignedIntentProduct.
#[test]
fn invoke_fresh_submit_refuses_nonzero_paid_intent() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let paid_plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::NonzeroPaidNative,
            0,
        );
        let (paid_fresh, _) = make_base_fresh_input(IntentActionKind::Grant, 2, 4_200_000_000, 100);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Grant, 2, 4_200_000_000, 100);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: paid_plan,
                },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x32),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(paid_fresh),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("nonzero paid must be refused"));

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        assert_eq!(
            err.recovery_action(),
            ValueRefusalRecoveryAction::FundSelfFundedRoute.into_recovery_action()
        );
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(
            downcast.kind(),
            &PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::NonzeroPaidIntent,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidNative),
                action_kind: None,
                chain_namespace: Some(Caip2ChainNamespace::Eip155),
            }
        );
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
    });
} // invoke_fresh_submit_refuses_nonzero_paid_intent

/// Covers: XA-04, CR-03@v4, BRANCH-INVOKE-RECEIPT-DECODE-OR-CRYPTO-REFUSED
/// Contract: fresh SubmitIntent refuses an intent expired relative to clock-port with ValueRefusal recovering SignedIntentProduct intact.
/// Arrange: adapter with virtual clock at 1_700_000_000 s, an intent expiring at 1_600_000_000 s, and an identical expected SignedIntentProduct copy.
/// Act: invoke SubmitIntent with the expired intent.
/// Assert: returns ValueRefusal, downcasts to SponsorSignatureInvalid, and recovers the exact SignedIntentProduct.
#[test]
fn invoke_fresh_submit_refuses_expired_intent() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            100,
        );
        let (expired_fresh, _) =
            make_base_fresh_input(IntentActionKind::Grant, 3, 1_600_000_000, 100);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Grant, 3, 1_600_000_000, 100);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x33),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(expired_fresh),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("expired intent must be refused"));

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(
            downcast.kind(),
            &PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                action_kind: Some(IntentActionKind::Grant),
                chain_namespace: Some(Caip2ChainNamespace::Eip155),
            }
        );
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
    });
} // invoke_fresh_submit_refuses_expired_intent

/// Covers: LC-10, XA-04, RO-05, BRANCH-INVOKE-LIABILITY-QUOTA-OR-NONCE-REPLAY-REFUSED
/// Contract: exceeding LC-10 max_sponsor_units_per_identity_window fails with ValueRefusal(SponsorBudgetExceeded), emits setting_key = "max_sponsor_units_per_identity_window", and recovers SignedIntentProduct intact.
/// Arrange: adapter with tight LC-10 identity window ceiling = 100, one committed 60-unit intent, a second 60-unit intent, and armed telemetry-capture guard.
/// Act: submit the second 60-unit intent exceeding the 100-unit identity window.
/// Assert: returns ValueRefusal, downcasts to SponsorBudgetExceeded, recovers the exact SignedIntentProduct, and captures setting_key = "max_sponsor_units_per_identity_window".
#[test]
fn invoke_fresh_submit_refuses_identity_window_liability_ceiling() {
    run_async(async {
        // Arrange
        let tight_bounds = build_paymaster_liability_bounds(PaymasterLiabilityBoundsOverrides {
            max_sponsor_units_per_intent: Some(100),
            max_sponsor_units_per_identity_window: Some(100),
            max_global_sponsor_units_per_window: Some(100),
            ..Default::default()
        });
        let settings = build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides {
            liability_bounds: Some(tight_bounds),
            ..Default::default()
        });
        let params =
            build_paymaster_submission_adapter_params(PaymasterSubmissionAdapterParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            });
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            100,
        );
        let (first_60, _) = make_base_fresh_input(IntentActionKind::Grant, 4, 4_200_000_000, 60);
        let _ = adapter
            .invoke(
                SubmissionPortParams {
                    plan_params: plan.clone(),
                },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x34),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(first_60),
                },
            )
            .await
            .unwrap_or_else(|err| unreachable!("first 60-unit submit must succeed: {err}"));
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_submission_paymaster::adapter".to_owned()],
            max_records: 64,
        });
        let (second_60, _) = make_base_fresh_input(IntentActionKind::Grant, 5, 4_200_000_000, 60);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Grant, 5, 4_200_000_000, 60);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x35),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(second_60),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("second 60-unit submit must exceed identity window"));
        let captured = guard.finish();

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(
            downcast.kind(),
            &PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::SponsorBudgetExceeded,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                action_kind: Some(IntentActionKind::Grant),
                chain_namespace: Some(Caip2ChainNamespace::Eip155),
            }
        );
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
        assert!(
            captured.events.iter().any(|e| {
                e.field("setting_key") == Some("max_sponsor_units_per_identity_window")
            })
        );
    });
} // invoke_fresh_submit_refuses_identity_window_liability_ceiling
