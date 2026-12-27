//! One-behavior-per-test unit tests for `call_signature`, `call_chain`, and fail-closed `call_chain_forms` refusals in `Fresh` `SubmitIntent`.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::FencingToken;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_port::ledger_views::ChainIdentifier;
use chain_port::port_substitute::{
    ChainSubstituteActivePosture, ConfigureEndpointPostureParams, ConfigureEndpointPosturePayload,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::declaration::{
    SignatureKeyUsageIsolation, VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor,
    VerifyingKeyProduct, VerifyingKeyView,
};
use submission_port::declaration::{SubmissionOperationKind, SubmissionPaymentClassForm};
use submission_port::error::SubmissionDisposition;
use submission_port::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionPortParams, SubmissionPortPayload,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{PaymasterFailureCategory, PaymasterInnerFamily, PaymasterSubmissionError};

use super::test::{
    build_test_inner_deps, build_test_inner_deps_bundle, conforming_test_transport,
    make_base_fresh_input, make_base_plan, make_exec_key, run_async,
};
use super::{
    PaymasterSubmissionAdapter, PaymasterSubmissionAdapterParamsOverrides,
    build_paymaster_submission_adapter_params,
};

/// Covers: CR-03@v4, LC07@v3, XA-04, RO-04, BRANCH-INVOKE-RECEIPT-DECODE-OR-CRYPTO-REFUSED
/// Contract: invalid intent signature verified via call_signature is lifted via PaymasterSubmissionError::from_signature_error inside an inner_signature child span with exact SignedIntentProduct recovery.
/// Arrange: adapter with a registered Secp256k1 VerifyingKeyProduct for signer_key_commitment [0x55; 64] that rejects dummy signature bytes, armed telemetry-capture guard, and fresh intent.
/// Act: invoke SubmitIntent so call_signature verifies the intent signature.
/// Assert: returns ValueRefusal, downcasts to PaymasterSubmissionError with InnerFamily(Signature) and preserved SignatureError source, recovers exact SignedIntentProduct, and captures inner_signature span.
#[test]
fn invoke_fresh_submit_refuses_invalid_intent_signature_via_call_signature() {
    run_async(async {
        // Arrange
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let verifying_key = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
            form_descriptor: VerifyingKeyFormDescriptor::Secp256k1,
            view: VerifyingKeyView {
                scheme_id: SignatureSchemeId::Secp256k1,
                usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
                composite_component_commitments: None,
                public_key_bytes: vec![0x02_u8; 33],
            },
        })
        .unwrap_or_else(|err| unreachable!("valid secp256k1 vk: {err}"));
        let adapter = PaymasterSubmissionAdapter::try_new(build_test_inner_deps(), params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport())
            .with_verifying_key([0x55_u8; BYTES64_IDENTIFIER_BYTES], verifying_key);
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_submission_paymaster::adapter".to_owned()],
            max_records: 64,
        });
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            500,
        );
        let (fresh, _) = make_base_fresh_input(IntentActionKind::Grant, 7, 4_200_000_000, 500);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Grant, 7, 4_200_000_000, 500);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x51),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(fresh),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| {
                unreachable!("invalid signature must be refused via call_signature")
            });
        let captured = guard.finish();

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(downcast.category(), PaymasterFailureCategory::InnerFamily);
        assert_eq!(
            downcast.inner_family(),
            Some(PaymasterInnerFamily::Signature)
        );
        assert!(downcast.signature_error().is_some());
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "adapter_submission_paymaster.inner_signature")
        );
    });
} // invoke_fresh_submit_refuses_invalid_intent_signature_via_call_signature

/// Covers: X33@v3, XA-04, RO-04, BRANCH-INVOKE-LIABILITY-QUOTA-OR-NONCE-REPLAY-REFUSED
/// Contract: unavailable chain-port endpoint during Fresh SubmitIntent fails closed via call_chain, lifting ChainError through PaymasterSubmissionError::from_chain_error with exact SignedIntentProduct recovery.
/// Arrange: inner deps bundle with Base ChainPortSubstitute switched to TransportUnavailable, armed telemetry-capture guard, and fresh intent.
/// Act: invoke SubmitIntent so check_chain_account_nonce_state calls call_chain.
/// Assert: returns PreEffectFailure, downcasts to PaymasterSubmissionError with InnerFamily(Chain) and preserved ChainError source, recovers exact SignedIntentProduct, and captures inner_chain span.
#[test]
fn invoke_fresh_submit_refuses_unavailable_chain_endpoint_via_call_chain() {
    run_async(async {
        // Arrange
        let bundle = build_test_inner_deps_bundle();
        bundle
            .base_chain_sub
            .configure_endpoint_posture(
                ConfigureEndpointPostureParams {
                    expected_chain: ChainIdentifier::Base,
                },
                ConfigureEndpointPosturePayload {
                    posture: ChainSubstituteActivePosture::TransportUnavailable,
                },
            )
            .unwrap_or_else(|err| unreachable!("configure posture failed: {err}"));
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(bundle.deps, params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let guard = arm(ArmCaptureParams {
            targets: vec!["adapter_submission_paymaster::adapter".to_owned()],
            max_records: 64,
        });
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            500,
        );
        let (fresh, _) = make_base_fresh_input(IntentActionKind::Grant, 8, 4_200_000_000, 500);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Grant, 8, 4_200_000_000, 500);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x52),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(fresh),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("unavailable chain endpoint must fail closed"));
        let captured = guard.finish();

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::PreEffectFailure);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(downcast.category(), PaymasterFailureCategory::InnerFamily);
        assert_eq!(downcast.inner_family(), Some(PaymasterInnerFamily::Chain));
        assert!(downcast.chain_error().is_some());
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "adapter_submission_paymaster.inner_chain")
        );
    });
} // invoke_fresh_submit_refuses_unavailable_chain_endpoint_via_call_chain

/// Covers: CR-09@v4, XA-04, BRANCH-INVOKE-RECEIPT-DECODE-OR-CRYPTO-REFUSED
/// Contract: unwired chain-forms-port member fails closed via call_chain_forms (no fail-open bypass), preserving ChainFormsError and recovering exact SignedIntentProduct.
/// Arrange: inner deps with empty chain_forms.members map, adapter constructed with valid params, and fresh Base intent.
/// Act: invoke SubmitIntent.
/// Assert: returns PreEffectFailure, downcasts to PaymasterSubmissionError with InnerFamily(ChainForms) and preserved ChainFormsError, and recovers exact SignedIntentProduct.
#[test]
fn invoke_fresh_submit_fails_closed_when_chain_forms_member_unwired() {
    run_async(async {
        // Arrange
        let mut deps = build_test_inner_deps();
        deps.chain_forms = ChainFormsCallDeps {
            members: BTreeMap::new(),
        };
        let params = build_paymaster_submission_adapter_params(
            PaymasterSubmissionAdapterParamsOverrides::default(),
        );
        let adapter = PaymasterSubmissionAdapter::try_new(deps, params)
            .unwrap_or_else(|err| unreachable!("adapter build failed: {err}"))
            .with_test_transport(conforming_test_transport());
        let plan = make_base_plan(
            SubmissionOperationKind::SubmitIntent,
            SubmissionPaymentClassForm::ZeroPricedFreePath,
            500,
        );
        let (fresh, _) = make_base_fresh_input(IntentActionKind::Grant, 9, 4_200_000_000, 500);
        let (expected_copy, _) =
            make_base_fresh_input(IntentActionKind::Grant, 9, 4_200_000_000, 500);

        // Act
        let err = adapter
            .invoke(
                SubmissionPortParams { plan_params: plan },
                SubmissionPortPayload {
                    idempotency_key: make_exec_key(0x53),
                    fencing_token: Some(FencingToken::initial()),
                    input_fingerprint: None,
                    envelope: SubmissionInvocationEnvelope::Fresh(fresh),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("unwired chain_forms member must fail closed"));

        // Assert
        assert_eq!(err.disposition(), SubmissionDisposition::PreEffectFailure);
        let downcast = err
            .downcast_member_source::<PaymasterSubmissionError>()
            .unwrap_or_else(|| unreachable!("expected PaymasterSubmissionError"));
        assert_eq!(downcast.category(), PaymasterFailureCategory::InnerFamily);
        assert_eq!(
            downcast.inner_family(),
            Some(PaymasterInnerFamily::ChainForms)
        );
        assert!(downcast.chain_forms_error().is_some());
        assert_eq!(
            err.into_unconsumed_signed_intent(),
            Some(expected_copy.signed_intent)
        );
    });
} // invoke_fresh_submit_fails_closed_when_chain_forms_member_unwired
