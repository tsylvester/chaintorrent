//! Unit tests for `UnconsumedPaymentInputs`, `PaymentFreshInput`, `PaymentCallEnvelope`, `PaymentSettlementOutput`, secret-free formatting, and `PaymentDeclarationError::source` in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, EvmSignedIntentViewOverrides, IntentActionKind,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentView,
    build_evm_signed_intent_view, build_signed_intent_product,
};

use super::{
    CreatePaymentLockRequestOverrides, PaymentCallEnvelope, PaymentCallPayloadOverrides,
    PaymentDeclarationDomain, PaymentDeclarationError, PaymentFinalityMode, PaymentFreshInput,
    PaymentFundingMode, PaymentIdentifier, PaymentLockLifecycleState, PaymentLockReceiptOverrides,
    PaymentLockStatusQueryOverrides, PaymentLockStatusSnapshotOverrides, PaymentOperationKind,
    PaymentOutputFormDescriptor, PaymentRefundReceiptOverrides, PaymentReleaseReceiptOverrides,
    PaymentResumeByKeyRequestOverrides, RefundPaymentOnExpiryRequestOverrides,
    ReleasePaymentOnDeliveryRequestOverrides, UnconsumedPaymentInputs,
    UnconsumedPaymentInputsConstructorParams, UnconsumedPaymentInputsConstructorParamsOverrides,
    build_create_payment_lock_request, build_payment_call_payload, build_payment_lock_receipt,
    build_payment_lock_status_query, build_payment_lock_status_snapshot,
    build_payment_refund_receipt, build_payment_release_receipt,
    build_payment_resume_by_key_request, build_refund_payment_on_expiry_request,
    build_release_payment_on_delivery_request, build_unconsumed_payment_inputs,
    build_unconsumed_payment_inputs_constructor_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: LC-05, RO-02, BRANCH-UNCONSUMED-INPUTS-ROUND-TRIP, BRANCH-UNCONSUMED-INPUTS-FORM-DESCRIPTOR-ONLY-FORMAT
/// Contract: UnconsumedPaymentInputs preserves move-only SignedIntentProduct custody with constant-time test-support equality and formats Debug/Display using only the SignedIntentFormDescriptor with zero raw payload or signature bytes.
/// Arrange: equal SignedIntentProduct fixtures carrying payload bytes [0xCA, 0xFE, 0xBA, 0xBE] and signature bytes [0xDE; 65], plus counterfactual unequal fixtures carrying payload bytes [0x11, 0x22, 0x33, 0x44].
/// Act: compare equal and unequal constructor params, wrap in UnconsumedPaymentInputs, format Debug and Display, inspect signed_intent_form/signed_intent, compare equal and unequal wrapped instances, and recover via into_signed_intent.
/// Assert: UnconsumedPaymentInputs, UnconsumedPaymentInputsConstructorParams, and PaymentDeclarationError are Send + Sync + 'static; constant-time equality accepts equal and rejects distinct params and wrapped instances; signed_intent_form() and signed_intent().form_descriptor() return EvmEip712; into_signed_intent yields the exact original SignedIntentProduct; and Debug and Display emit only the form descriptor without raw payload or signature bytes.
#[test]
fn unconsumed_payment_inputs_round_trips_by_move_and_formats_form_descriptor_only() {
    // Arrange
    let params_a = build_unconsumed_payment_inputs_constructor_params(
        UnconsumedPaymentInputsConstructorParamsOverrides {
            signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                            signature_bytes: Some(vec![0xDE; 65]),
                            ..EvmSignedIntentViewOverrides::default()
                        },
                    ))),
                },
            )),
        },
    );
    let params_b = build_unconsumed_payment_inputs_constructor_params(
        UnconsumedPaymentInputsConstructorParamsOverrides {
            signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                            signature_bytes: Some(vec![0xDE; 65]),
                            ..EvmSignedIntentViewOverrides::default()
                        },
                    ))),
                },
            )),
        },
    );
    let params_different = build_unconsumed_payment_inputs_constructor_params(
        UnconsumedPaymentInputsConstructorParamsOverrides {
            signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(vec![0x11, 0x22, 0x33, 0x44]),
                            signature_bytes: Some(vec![0xDE; 65]),
                            ..EvmSignedIntentViewOverrides::default()
                        },
                    ))),
                },
            )),
        },
    );
    let wrapped_b =
        build_unconsumed_payment_inputs(UnconsumedPaymentInputsConstructorParamsOverrides {
            signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                            signature_bytes: Some(vec![0xDE; 65]),
                            ..EvmSignedIntentViewOverrides::default()
                        },
                    ))),
                },
            )),
        });
    let wrapped_different =
        build_unconsumed_payment_inputs(UnconsumedPaymentInputsConstructorParamsOverrides {
            signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(vec![0x11, 0x22, 0x33, 0x44]),
                            signature_bytes: Some(vec![0xDE; 65]),
                            ..EvmSignedIntentViewOverrides::default()
                        },
                    ))),
                },
            )),
        });
    let expected_intent = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
            EvmSignedIntentViewOverrides {
                call_payload: Some(vec![0xCA, 0xFE, 0xBA, 0xBE]),
                signature_bytes: Some(vec![0xDE; 65]),
                ..EvmSignedIntentViewOverrides::default()
            },
        ))),
    });

    // Act
    let params_equal = params_a == params_b;
    let params_unequal = params_a != params_different;
    let wrapped_a = UnconsumedPaymentInputs::from_signed_intent(params_a);
    let debug_text = format!("{wrapped_a:?}");
    let display_text = format!("{wrapped_a}");
    let form = wrapped_a.signed_intent_form();
    let borrowed_form = wrapped_a.signed_intent().form_descriptor();
    let wrapped_equal = wrapped_a == wrapped_b;
    let wrapped_unequal = wrapped_a != wrapped_different;
    let recovered = wrapped_a.into_signed_intent();

    // Assert
    assert_send_sync_static::<UnconsumedPaymentInputs>();
    assert_send_sync_static::<UnconsumedPaymentInputsConstructorParams>();
    assert_send_sync_static::<PaymentDeclarationError>();
    assert!(params_equal);
    assert!(params_unequal);
    assert!(wrapped_equal);
    assert!(wrapped_unequal);
    assert_eq!(form, SignedIntentFormDescriptor::EvmEip712);
    assert_eq!(borrowed_form, SignedIntentFormDescriptor::EvmEip712);
    assert_eq!(recovered, expected_intent);
    assert_eq!(
        debug_text,
        "UnconsumedPaymentInputs { signed_intent_form: EvmEip712 }"
    );
    assert_eq!(
        display_text,
        "UnconsumedPaymentInputs(signed_intent_form=signed_intent_evm_eip712)"
    );
    assert!(debug_text.contains("EvmEip712"));
    assert!(display_text.contains("evm_eip712"));
    assert!(!debug_text.contains("202"));
    assert!(!debug_text.contains("222"));
    assert!(!display_text.contains("cafebabe"));
    assert!(!display_text.contains("dedede"));
} // unconsumed_payment_inputs_round_trips_by_move_and_formats_form_descriptor_only

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-FRESH-INPUT-PROJECTIONS-AND-RECOVERY, BRANCH-CALL-ENVELOPE-FRESH, BRANCH-CALL-ENVELOPE-RESUME-BY-KEY
/// Contract: PaymentFreshInput (Lock, Release, Refund) and PaymentCallEnvelope (Fresh, ResumeByKey) project exact form, lock ID, asset, amount, and signed intent, and recover UnconsumedPaymentInputs solely on Fresh envelopes.
/// Arrange: Lock, Release, and Refund fresh requests, expected SignedIntentProduct values for each action, a Fresh PaymentCallPayload, and a ResumeByKey PaymentCallEnvelope.
/// Act: project accessors on all three PaymentFreshInput variants and both PaymentCallEnvelope arms, and extract unconsumed inputs via into_unconsumed_inputs / try_into_unconsumed_inputs.
/// Assert: every projection matches its underlying request, each extracted SignedIntentProduct matches its expected intent by constant-time equality, and ResumeByKey yields None.
#[test]
fn fresh_input_and_call_envelope_project_metadata_and_recover_unconsumed_inputs() {
    // Arrange
    let lock_req = build_create_payment_lock_request(CreatePaymentLockRequestOverrides::default());
    let expected_lock_id = lock_req.lock_id;
    let expected_asset = lock_req.payment_asset_id.clone();
    let expected_amount = lock_req.amount;
    let expected_lock_form = lock_req.input_form;
    let expected_lock_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides {
                    action_kind: Some(IntentActionKind::Lock),
                    ..EvmSignedIntentViewOverrides::default()
                },
            ))),
        });
    let release_req = build_release_payment_on_delivery_request(
        ReleasePaymentOnDeliveryRequestOverrides::default(),
    );
    let expected_release_form = release_req.input_form;
    let expected_release_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides {
                    action_kind: Some(IntentActionKind::Deliver),
                    ..EvmSignedIntentViewOverrides::default()
                },
            ))),
        });
    let refund_req =
        build_refund_payment_on_expiry_request(RefundPaymentOnExpiryRequestOverrides::default());
    let expected_refund_form = refund_req.input_form;
    let expected_refund_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
            view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                EvmSignedIntentViewOverrides {
                    action_kind: Some(IntentActionKind::WithdrawLapsedLock),
                    ..EvmSignedIntentViewOverrides::default()
                },
            ))),
        });
    let resume_req = build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides {
        operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
        ..PaymentResumeByKeyRequestOverrides::default()
    });
    let resume_lock_id = resume_req.lock_id;
    let resume_envelope = PaymentCallEnvelope::ResumeByKey(resume_req);

    // Act
    let lock_fresh = PaymentFreshInput::Lock(lock_req);
    let lock_projections = (
        lock_fresh.input_form(),
        lock_fresh.lock_id(),
        lock_fresh.payment_asset_id().clone(),
        lock_fresh.amount(),
        lock_fresh.signed_intent().form_descriptor(),
    );
    let fresh_payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        envelope: Some(PaymentCallEnvelope::Fresh(Box::new(lock_fresh))),
        ..PaymentCallPayloadOverrides::default()
    });
    let release_fresh = PaymentFreshInput::Release(release_req);
    let refund_fresh = PaymentFreshInput::Refund(refund_req);
    let release_projections = (
        release_fresh.input_form(),
        release_fresh.lock_id(),
        release_fresh.payment_asset_id().clone(),
        release_fresh.amount(),
        release_fresh.signed_intent().form_descriptor(),
    );
    let refund_projections = (
        refund_fresh.input_form(),
        refund_fresh.lock_id(),
        refund_fresh.payment_asset_id().clone(),
        refund_fresh.amount(),
        refund_fresh.signed_intent().form_descriptor(),
    );
    let recovered_release = release_fresh.into_unconsumed_inputs();
    let recovered_refund = refund_fresh.into_unconsumed_inputs();

    let fresh_op = fresh_payload.envelope.operation_kind();
    let fresh_lock_id = fresh_payload.envelope.lock_id();
    let fresh_recovered = fresh_payload.envelope.try_into_unconsumed_inputs();

    let resume_op = resume_envelope.operation_kind();
    let resume_id = resume_envelope.lock_id();
    let resume_recovered = resume_envelope.try_into_unconsumed_inputs();

    // Assert
    assert_eq!(lock_projections.0, expected_lock_form);
    assert_eq!(lock_projections.1, expected_lock_id);
    assert_eq!(lock_projections.2, expected_asset);
    assert_eq!(lock_projections.3, expected_amount);
    assert_eq!(lock_projections.4, SignedIntentFormDescriptor::EvmEip712);

    assert_eq!(release_projections.0, expected_release_form);
    assert_eq!(release_projections.1, expected_lock_id);
    assert_eq!(release_projections.2, expected_asset);
    assert_eq!(release_projections.3, expected_amount);
    assert_eq!(release_projections.4, SignedIntentFormDescriptor::EvmEip712);
    assert_eq!(
        recovered_release.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        recovered_release.into_signed_intent(),
        expected_release_intent
    );

    assert_eq!(refund_projections.0, expected_refund_form);
    assert_eq!(refund_projections.1, expected_lock_id);
    assert_eq!(refund_projections.2, expected_asset);
    assert_eq!(refund_projections.3, expected_amount);
    assert_eq!(refund_projections.4, SignedIntentFormDescriptor::EvmEip712);
    assert_eq!(
        recovered_refund.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        recovered_refund.into_signed_intent(),
        expected_refund_intent
    );

    assert_eq!(fresh_op, PaymentOperationKind::CreateLock);
    assert_eq!(fresh_lock_id, expected_lock_id);
    let fresh_unconsumed =
        fresh_recovered.expect("Fresh envelope returns Some(UnconsumedPaymentInputs)");
    assert_eq!(
        fresh_unconsumed.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(fresh_unconsumed.into_signed_intent(), expected_lock_intent);

    assert_eq!(resume_op, PaymentOperationKind::ReleaseOnDelivery);
    assert_eq!(resume_id, resume_lock_id);
    assert!(resume_recovered.is_none());
} // fresh_input_and_call_envelope_project_metadata_and_recover_unconsumed_inputs

/// Covers: LC-05, LC-10, BS28, BRANCH-SETTLEMENT-OUTPUT-PROJECTIONS
/// Contract: PaymentSettlementOutput (Locked, Released, Refunded) projects exact output_form, lock_id, lifecycle_state, and outcome_envelope, and PaymentLockStatusSnapshot supports explicit None fields on Absent locks.
/// Arrange: built PaymentLockReceipt, PaymentReleaseReceipt, PaymentRefundReceipt, PaymentLockStatusQuery, and Absent + ProvisionalLocked PaymentLockStatusSnapshot fixtures.
/// Act: wrap each receipt in PaymentSettlementOutput and query output_form, lock_id, lifecycle_state, and outcome_envelope.
/// Assert: each output arm matches its receipt's form, lock ID, lifecycle state (ProvisionalLocked, ReleasedToSeller, RefundedToBuyer), and outcome envelope; Absent snapshot has None optional fields.
#[test]
fn settlement_output_projects_receipt_metadata_and_absent_snapshot_exposes_none_fields() {
    // Arrange
    let lock_receipt = build_payment_lock_receipt(PaymentLockReceiptOverrides::default());
    let release_receipt = build_payment_release_receipt(PaymentReleaseReceiptOverrides::default());
    let refund_receipt = build_payment_refund_receipt(PaymentRefundReceiptOverrides::default());
    let query = build_payment_lock_status_query(PaymentLockStatusQueryOverrides::default());
    let absent_snapshot = build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides {
        lifecycle_state: Some(PaymentLockLifecycleState::Absent),
        ..PaymentLockStatusSnapshotOverrides::default()
    });
    let locked_snapshot =
        build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides::default());

    let locked_out = super::PaymentSettlementOutput::Locked(Box::new(lock_receipt.clone()));
    let released_out = super::PaymentSettlementOutput::Released(Box::new(release_receipt.clone()));
    let refunded_out = super::PaymentSettlementOutput::Refunded(Box::new(refund_receipt.clone()));

    // Act
    let locked_form = locked_out.output_form();
    let locked_id = locked_out.lock_id();
    let locked_state = locked_out.lifecycle_state();
    let locked_env = locked_out.outcome_envelope().clone();
    let released_form = released_out.output_form();
    let released_id = released_out.lock_id();
    let released_state = released_out.lifecycle_state();
    let released_env = released_out.outcome_envelope().clone();
    let refunded_form = refunded_out.output_form();
    let refunded_id = refunded_out.lock_id();
    let refunded_state = refunded_out.lifecycle_state();
    let refunded_env = refunded_out.outcome_envelope().clone();

    // Assert
    assert_eq!(locked_form, lock_receipt.output_form);
    assert_eq!(locked_id, lock_receipt.lock_id);
    assert_eq!(locked_state, PaymentLockLifecycleState::ProvisionalLocked);
    assert_eq!(locked_env, lock_receipt.outcome_envelope);

    assert_eq!(released_form, release_receipt.output_form);
    assert_eq!(released_id, release_receipt.lock_id);
    assert_eq!(released_state, PaymentLockLifecycleState::ReleasedToSeller);
    assert_eq!(released_env, release_receipt.outcome_envelope);

    assert_eq!(refunded_form, refund_receipt.output_form);
    assert_eq!(refunded_id, refund_receipt.lock_id);
    assert_eq!(refunded_state, PaymentLockLifecycleState::RefundedToBuyer);
    assert_eq!(refunded_env, refund_receipt.outcome_envelope);

    assert_eq!(query.lock_id, absent_snapshot.lock_id);
    assert!(absent_snapshot.payment_asset_id.is_none());
    assert!(absent_snapshot.amount.is_none());
    assert!(absent_snapshot.expiry_window.is_none());
    assert!(absent_snapshot.settled_tier.is_none());
    assert!(locked_snapshot.payment_asset_id.is_some());
    assert!(locked_snapshot.amount.is_some());
    assert!(locked_snapshot.expiry_window.is_some());
    assert!(locked_snapshot.settled_tier.is_some());
} // settlement_output_projects_receipt_metadata_and_absent_snapshot_exposes_none_fields

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE
/// Contract: every PaymentDeclarationError variant formats secret-free diagnostics via Display, and std::error::Error::source returns Some(inner) downcastable to DeploymentIdentityError solely on DeploymentIdentity and None on every other variant.
/// Arrange: all 33 PaymentDeclarationError variants including DeploymentIdentity(ZeroPaymentAssetId).
/// Act: format Display and inspect Error::source() on every variant.
/// Assert: every variant produces non-empty diagnostic text, DeploymentIdentity::source() downcasts to DeploymentIdentityError::ZeroPaymentAssetId, and every other variant returns source() == None.
#[test]
fn payment_declaration_error_display_and_source_cover_every_variant() {
    // Arrange
    let sample_output = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
        finality_mode: PaymentFinalityMode::Compensable,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let inner_err = DeploymentIdentityError::ZeroPaymentAssetId;
    let wrapped = PaymentDeclarationError::DeploymentIdentity(inner_err.clone());
    let non_source_variants = [
        PaymentDeclarationError::UnknownIdentifierName {
            domain: PaymentDeclarationDomain::PaymentIdentifier,
            unrecognized_name: "bogus".to_owned(),
        },
        PaymentDeclarationError::UnknownWireCode {
            domain: PaymentDeclarationDomain::OperationKind,
            wire_code: 0,
        },
        PaymentDeclarationError::ZeroPaymentAmount,
        PaymentDeclarationError::AmountArithmeticOverflow,
        PaymentDeclarationError::AmountArithmeticUnderflow,
        PaymentDeclarationError::ZeroPaymentLockId,
        PaymentDeclarationError::ZeroExpiryTimestamp,
        PaymentDeclarationError::ExpiryNotAfterCreation {
            created_at_unix_seconds: 100,
            expires_at_unix_seconds: 100,
        },
        PaymentDeclarationError::ExpiryWindowBelowMinimum {
            duration_seconds: 10,
            min_seconds: 60,
        },
        PaymentDeclarationError::ExpiryWindowExceedsMaximum {
            duration_seconds: 3_000_000,
            max_seconds: 2_592_000,
        },
        PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
            funding_mode: PaymentFundingMode::SponsoredSubsidy,
        },
        PaymentDeclarationError::PaymentAssetFormMismatch {
            payment_identifier: PaymentIdentifier::Native,
            expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
            actual_form: PaymentAssetIdFormDescriptor::Digest,
        },
        PaymentDeclarationError::ChainGeometryMismatch {
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        },
        PaymentDeclarationError::DeliveryProofFormMismatch {
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            expected_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            actual_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
        },
        PaymentDeclarationError::FreezeCutoverUnsupportedOnNamespace {
            chain_namespace: Caip2ChainNamespace::ChainPq,
        },
        PaymentDeclarationError::OutputLifecycleStateMismatch {
            operation_kind: PaymentOperationKind::CreateLock,
            expected_state: PaymentLockLifecycleState::ProvisionalLocked,
            actual_state: PaymentLockLifecycleState::Absent,
        },
        PaymentDeclarationError::CallDeadlineOutOfBounds {
            deadline_millis: 50,
            min_millis: 100,
            max_millis: 300_000,
        },
        PaymentDeclarationError::EmptyDeclarationSet {
            domain: PaymentDeclarationDomain::ChainNamespace,
        },
        PaymentDeclarationError::AdmittedPaymentAssetCountExceedsMaximum {
            actual_count: 65,
            max_count: 64,
        },
        PaymentDeclarationError::ZeroAdmittedPaymentAssetKey,
        PaymentDeclarationError::AdmittedPaymentAssetKeyMismatch,
        PaymentDeclarationError::UnsupportedChainNamespace {
            chain_namespace: Caip2ChainNamespace::ChainPq,
        },
        PaymentDeclarationError::MemberIdentifierMismatch {
            expected_member: PaymentIdentifier::Native,
            actual_member: PaymentIdentifier::ContractAsset,
        },
        PaymentDeclarationError::MissingExpectedOutputForm {
            expected_output_form: sample_output,
        },
        PaymentDeclarationError::UnsupportedOutcomeRecordVersion {
            version: SettlementOutcomeRecordVersion::V1,
        },
        PaymentDeclarationError::IncompleteFinalityDeclaration {
            operation_kind: PaymentOperationKind::CreateLock,
        },
        PaymentDeclarationError::FinalityModeMismatch {
            operation_kind: PaymentOperationKind::CreateLock,
            expected_mode: PaymentFinalityMode::Compensable,
            actual_mode: PaymentFinalityMode::Terminal,
        },
        PaymentDeclarationError::MissingCompensableLifecyclePairing,
        PaymentDeclarationError::IncompleteCrashRepetitionDeclaration {
            operation_kind: PaymentOperationKind::CreateLock,
        },
        PaymentDeclarationError::NonIrreversiblePaymentMemberRefused,
        PaymentDeclarationError::MissingPostAdmissionRefusalDeclaration,
        PaymentDeclarationError::PostEffectRefusalDisallowed,
    ];

    // Act
    let wrapped_display = format!("{wrapped}");
    let wrapped_source = wrapped
        .source()
        .and_then(|err| err.downcast_ref::<DeploymentIdentityError>())
        .cloned();

    // Assert
    assert!(!wrapped_display.is_empty());
    assert_eq!(wrapped_source, Some(inner_err));
    for variant in non_source_variants {
        let rendered = format!("{variant}");
        assert!(!rendered.is_empty());
        assert!(variant.source().is_none());
    }
} // payment_declaration_error_display_and_source_cover_every_variant
